// Bulk-create Halo storage monitors from a CSV — C# / .NET wrapper.
// Equivalent to create_storage_monitors.py for environments without Python.
//
// Run:
//   dotnet run --project CreateStorageMonitors.csproj -- <csvFile> [--dry-run]
//
// CSV format (header row required):
//   provider,resourceId,policyName,rootId
//   sharepoint,b!abc123...,strict-finance,site-id-here
//   onedrive,user-graph-object-id,balanced,
//   outlook,user-graph-object-id,strict-finance,tenant-id-here
//
// Env: HALO_BASE_URL, HALO_TOKEN (or HALO_BASIC_AUTH)
//
// Targets net8.0. No external NuGet packages.

using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

LoadDotEnv();

const string ExpectedHeader = "provider,resourceId,policyName,rootId";

var providerRoute = new Dictionary<string, string>(StringComparer.Ordinal)
{
    ["sharepoint"] = "api/sharepoint/v1.0/monitors",
    ["onedrive"]   = "api/onedrive/v1.0/monitors",
    // Outlook controller uses a capital O in its route attribute.
    ["outlook"]    = "api/Outlook/v1.0/monitors",
};

string? csvFile = null;
bool dryRun = false;
foreach (var a in args)
{
    if (a == "--dry-run") dryRun = true;
    else if (a.StartsWith('-')) return Die($"unknown option: {a}", 2);
    else if (csvFile is null) csvFile = a;
    else return Die("too many positional arguments", 2);
}
if (csvFile is null)
    return Die("usage: dotnet run -- <csvFile> [--dry-run]", 2);
if (!File.Exists(csvFile)) return Die($"cannot read CSV: {csvFile}");

var baseUrl = Environment.GetEnvironmentVariable("HALO_BASE_URL")?.TrimEnd('/');
if (string.IsNullOrEmpty(baseUrl)) return Die("HALO_BASE_URL not set — see references/auth.md");
AssertSafeUrl(baseUrl);

AuthenticationHeaderValue authHeader;
var token = Environment.GetEnvironmentVariable("HALO_TOKEN");
var basicAuth = Environment.GetEnvironmentVariable("HALO_BASIC_AUTH");
if (!string.IsNullOrEmpty(token))
    authHeader = new AuthenticationHeaderValue("Bearer", token);
else if (!string.IsNullOrEmpty(basicAuth))
    authHeader = new AuthenticationHeaderValue("Basic",
        Convert.ToBase64String(Encoding.UTF8.GetBytes(basicAuth)));
else
    return Die("no credentials: set HALO_TOKEN or HALO_BASIC_AUTH");

var lines = await File.ReadAllLinesAsync(csvFile);
if (lines.Length == 0) return Die("CSV is empty");
if (lines[0].TrimEnd('\r') != ExpectedHeader)
    return Die($"CSV header must be exactly: {ExpectedHeader} (got: {lines[0]})");

// Group monitors by (provider, rootId), preserving insertion order.
var groups = new Dictionary<(string provider, string rootId), List<JsonObject>>();
var order = new List<(string provider, string rootId)>();
for (int i = 1; i < lines.Length; i++)
{
    var raw = lines[i].TrimEnd('\r');
    if (string.IsNullOrEmpty(raw)) continue;
    var cells = ParseCsvRow(raw);
    if (cells.Count < 4) return Die($"row {i + 1}: expected 4 columns, got {cells.Count}");
    var provider = cells[0].Trim().ToLowerInvariant();
    var resourceId = cells[1].Trim();
    var policyName = cells[2].Trim();
    if (string.IsNullOrEmpty(policyName)) policyName = "default";
    var rootId = cells[3].Trim();
    if (!providerRoute.ContainsKey(provider)) return Die($"row {i + 1}: unknown provider: {provider}");
    if (string.IsNullOrEmpty(resourceId)) return Die($"row {i + 1}: empty resourceId");
    var key = (provider, rootId);
    if (!groups.TryGetValue(key, out var list))
    {
        list = new List<JsonObject>();
        groups[key] = list;
        order.Add(key);
    }
    list.Add(new JsonObject
    {
        ["resourceId"] = resourceId,
        ["policyName"] = policyName,
    });
}

// AllowAutoRedirect = false prevents the SSRF guard from being bypassed by
// a 30x response pointing at a private/attacker-chosen host. (CWE-918)
// Set HALO_ALLOW_REDIRECTS=1 to opt in (e.g. behind load balancers, vanity URLs).
using var handler = new HttpClientHandler
{
    AllowAutoRedirect = Environment.GetEnvironmentVariable("HALO_ALLOW_REDIRECTS") == "1",
};
using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
http.DefaultRequestHeaders.Authorization = authHeader;

var prettyOpts = new JsonSerializerOptions { WriteIndented = true };
int fail = 0;
foreach (var key in order)
{
    var (provider, rootId) = key;
    var monitors = groups[key];
    var url = $"{baseUrl}/{providerRoute[provider]}";

    var body = new JsonObject();
    if (!string.IsNullOrEmpty(rootId)) body["rootId"] = rootId;
    var arr = new JsonArray();
    foreach (var m in monitors) arr.Add(m.DeepClone());
    body["monitors"] = arr;
    var json = body.ToJsonString();

    Console.Error.WriteLine();
    Console.Error.WriteLine($"[{provider}] {monitors.Count} monitor(s) -> {url}");
    if (dryRun)
    {
        Console.WriteLine(JsonNode.Parse(json)!.ToJsonString(prettyOpts));
        continue;
    }

    HttpResponseMessage resp;
    try
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
        resp = await http.SendAsync(req);
    }
    catch (HttpRequestException e)
    {
        fail++;
        Console.Error.WriteLine($"  FAILED (network): {e.Message}");
        continue;
    }

    if (resp.IsSuccessStatusCode)
    {
        Console.Error.WriteLine($"  ok ({(int)resp.StatusCode})");
    }
    else
    {
        fail++;
        var payload = await resp.Content.ReadAsStringAsync();
        Console.Error.WriteLine($"  FAILED ({(int)resp.StatusCode}): {payload}");
    }
    resp.Dispose();
}

if (fail > 0)
{
    Console.Error.WriteLine();
    Console.Error.WriteLine($"{fail} group(s) failed.");
    return 1;
}
return 0;

// Minimal RFC-4180-ish CSV row reader. Handles double-quoted fields with
// embedded commas and "" escape. Sufficient for Graph IDs which usually
// contain neither, but defensive against quoted values.
static List<string> ParseCsvRow(string line)
{
    var result = new List<string>();
    var sb = new StringBuilder();
    int i = 0;
    while (i <= line.Length)
    {
        sb.Clear();
        if (i < line.Length && line[i] == '"')
        {
            i++;
            while (i < line.Length)
            {
                if (line[i] == '"')
                {
                    if (i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i += 2; }
                    else { i++; break; }
                }
                else
                {
                    sb.Append(line[i++]);
                }
            }
        }
        else
        {
            while (i < line.Length && line[i] != ',') sb.Append(line[i++]);
        }
        result.Add(sb.ToString());
        if (i < line.Length && line[i] == ',') { i++; continue; }
        break;
    }
    return result;
}

static int Die(string msg, int exitCode = 1)
{
    Console.Error.WriteLine($"create_storage_monitors: {msg}");
    return exitCode;
}

// Validate URL scheme and destination address before making outbound requests.
// Mirrors create_storage_monitors.py's _assert_safe_url. Hostnames pass here;
// DNS resolution happens inside HttpClient and is not re-checked (DNS
// rebinding is a known limitation in the .NET runtime). (CWE-918, CWE-939)
//
// Opt-outs (set in the environment):
//   HALO_ALLOW_HTTP=1               permit http:// URLs
//   HALO_ALLOW_PRIVATE_NETWORKS=1   permit RFC1918/loopback (on-prem Halo)
//
// Cloud IMDS (169.254.169.254) is ALWAYS blocked regardless of any flag.
static void AssertSafeUrl(string url)
{
    bool allowHttp = Environment.GetEnvironmentVariable("HALO_ALLOW_HTTP") == "1";
    bool allowPrivate = Environment.GetEnvironmentVariable("HALO_ALLOW_PRIVATE_NETWORKS") == "1";
    if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
    { Die($"refusing unsafe URL: {url}"); Environment.Exit(1); }
    if (!allowHttp && uri!.Scheme != Uri.UriSchemeHttps)
    { Die($"URL scheme must be https (set HALO_ALLOW_HTTP=1 to permit http): {url}"); Environment.Exit(1); }
    if (uri!.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
    { Die($"URL scheme must be http or https: {url}"); Environment.Exit(1); }
    if (IPAddress.TryParse(uri.Host, out var addr))
    {
        // Always block cloud IMDS
        if (uri.Host == "169.254.169.254")
        { Die($"URL targets cloud metadata service (IMDS) — always blocked: {url}"); Environment.Exit(1); }
        if (!allowPrivate && IsPrivateIp(addr))
        { Die($"URL targets private/reserved address (set HALO_ALLOW_PRIVATE_NETWORKS=1 for on-prem): {url}"); Environment.Exit(1); }
    }
}

static bool IsPrivateIp(IPAddress addr)
{
    if (IPAddress.IsLoopback(addr)) return true;
    var b = addr.GetAddressBytes();
    if (addr.AddressFamily == AddressFamily.InterNetwork)
    {
        if (b[0] == 10) return true;
        if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
        if (b[0] == 192 && b[1] == 168) return true;
        if (b[0] == 169 && b[1] == 254) return true;
        if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;
    }
    if (addr.AddressFamily == AddressFamily.InterNetworkV6)
    {
        if (addr.IsIPv6LinkLocal) return true;
        if ((b[0] & 0xfe) == 0xfc) return true;
    }
    return false;
}

// Load .env from CWD if present, then .claude/.env as a fallback. Does not
// override variables already set in the process env, so settings.local.json,
// shell exports, and CI secrets still win.
//
// Runs unconditionally on every invocation. If you don't want auto-loading in
// this environment, don't put a `.env` in CWD or `.claude/`.
static void LoadDotEnv()
{
    foreach (var path in new[] { ".env", Path.Combine(".claude", ".env") })
    {
        if (!File.Exists(path)) continue;
        foreach (var raw in File.ReadAllLines(path))
        {
            var line = raw.TrimStart();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            int eq = line.IndexOf('=');
            if (eq <= 0) continue;
            var k = line[..eq].TrimEnd();
            if (!System.Text.RegularExpressions.Regex.IsMatch(k, "^[A-Za-z_][A-Za-z0-9_]*$"))
                continue;
            var v = line[(eq + 1)..].TrimStart();
            if (v.Length >= 2 &&
                ((v[0] == '"' && v[^1] == '"') || (v[0] == '\'' && v[^1] == '\'')))
            {
                v = v[1..^1];
            }
            if (Environment.GetEnvironmentVariable(k) is null)
                Environment.SetEnvironmentVariable(k, v);
        }
    }
}
