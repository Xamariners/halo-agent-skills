// Halo policy CRUD — C# / .NET wrapper for the Halo administrative API.
// Equivalent to apply_policy.py for environments without Python.
//
// Run:
//   dotnet run --project ApplyPolicy.csproj -- <schema> <policyName> [bodyFile] [--mode MODE] [--dry-run]
//
// Schemas: syncapiv1 | icapv1 | xmlvalidationv1
// Modes:   create (default) | update | reset | get | delete
//
// Env:
//   HALO_BASE_URL    required, e.g. https://halo.customer.example.com
//   HALO_TOKEN       Bearer JWT (preferred)
//   HALO_BASIC_AUTH  Alternative: "user:pass"
//
// Auto-detects schema-prefixed vs flat routing. Use --dry-run to preview the
// request.
//
// Mutating the `default` policy is permitted but should be guarded at the
// agent/SKILL.md layer — it is the deployment-wide fallback used by every CDR
// consumer that does not pass a `policyName=` query parameter.
//
// Targets net8.0. No external NuGet packages.

using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

LoadDotEnv();

var schemaToFlat = new Dictionary<string, string>(StringComparer.Ordinal)
{
    ["syncapiv1"] = "policies",
    ["icapv1"] = "profiles",
    ["xmlvalidationv1"] = "xml-policies",
};
var modes = new HashSet<string>(StringComparer.Ordinal)
    { "create", "update", "reset", "get", "delete" };

// --- arg parsing ---
string mode = "create";
bool dryRun = false;
var positional = new List<string>();
for (int i = 0; i < args.Length; i++)
{
    var a = args[i];
    if (a == "--mode" && i + 1 < args.Length) mode = args[++i];
    else if (a.StartsWith("--mode=", StringComparison.Ordinal)) mode = a["--mode=".Length..];
    else if (a == "--dry-run") dryRun = true;
    else if (a.StartsWith('-')) return Die($"unknown option: {a}", 2);
    else positional.Add(a);
}
if (positional.Count is < 2 or > 3)
    return Die("usage: dotnet run -- <schema> <policyName> [bodyFile] [--mode MODE] [--dry-run]", 2);
var schema = positional[0];
var policyName = positional[1];
var bodyFile = positional.Count == 3 ? positional[2] : null;

if (!schemaToFlat.ContainsKey(schema))
    return Die($"schema must be one of: {string.Join(", ", schemaToFlat.Keys)}", 2);
if (!modes.Contains(mode))
    return Die($"mode must be one of: {string.Join(", ", modes)}", 2);
if ((mode == "create" || mode == "update") && bodyFile is null)
    return Die($"bodyFile is required for {mode}", 2);

var baseUrl = Environment.GetEnvironmentVariable("HALO_BASE_URL")?.TrimEnd('/');
if (string.IsNullOrEmpty(baseUrl)) return Die("HALO_BASE_URL not set — see references/auth.md");
AssertSafeUrl(baseUrl);

AuthenticationHeaderValue authHeader;
string redactedAuth;
var token = Environment.GetEnvironmentVariable("HALO_TOKEN");
var basicAuth = Environment.GetEnvironmentVariable("HALO_BASIC_AUTH");
if (!string.IsNullOrEmpty(token))
{
    authHeader = new AuthenticationHeaderValue("Bearer", token);
    redactedAuth = "Bearer <redacted>";
}
else if (!string.IsNullOrEmpty(basicAuth))
{
    authHeader = new AuthenticationHeaderValue("Basic",
        Convert.ToBase64String(Encoding.UTF8.GetBytes(basicAuth)));
    redactedAuth = "Basic <redacted>";
}
else
    return Die("no credentials: set HALO_TOKEN or HALO_BASIC_AUTH");

string? bodyJson = null;
if (mode == "create" || mode == "update")
{
    string text;
    try { text = await File.ReadAllTextAsync(bodyFile!); }
    catch (Exception e) { return Die($"cannot read body file {bodyFile}: {e.Message}"); }
    try { JsonNode.Parse(text); }
    catch (JsonException e) { return Die($"body file {bodyFile} is not valid JSON: {e.Message}"); }
    bodyJson = text;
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

var routing = await DetectRouting();
Console.Error.WriteLine($"[apply_policy] routing={routing} schema={schema} policy={policyName} mode={mode}");

var enc = Uri.EscapeDataString(policyName);
var url = routing == "schema"
    ? $"{baseUrl}/api/v1/schemas/{schema}/policies/{enc}"
    : $"{baseUrl}/api/v1/{schemaToFlat[schema]}/{enc}";

string httpMethod, finalUrl;
bool hasBody = false;
switch (mode)
{
    case "get":    httpMethod = "GET";    finalUrl = url; break;
    case "delete": httpMethod = "DELETE"; finalUrl = url; break;
    case "reset":  httpMethod = "PUT";    finalUrl = $"{url}/reset"; break;
    case "create": httpMethod = "POST";   finalUrl = url; hasBody = true; break;
    case "update": httpMethod = "PUT";    finalUrl = url; hasBody = true; break;
    default:       return Die($"unreachable mode {mode}");
}

if (dryRun)
{
    Console.Error.WriteLine($"[dry-run] {httpMethod} {finalUrl}");
    Console.Error.WriteLine($"[dry-run] Authorization: {redactedAuth}");
    if (hasBody)
    {
        Console.Error.WriteLine("[dry-run] body:");
        Console.WriteLine(PrettyJson(bodyJson!));
    }
    return 0;
}

using var req = new HttpRequestMessage(new HttpMethod(httpMethod), finalUrl);
if (hasBody)
    req.Content = new StringContent(bodyJson!, Encoding.UTF8, "application/json");

HttpResponseMessage resp;
try { resp = await http.SendAsync(req); }
catch (HttpRequestException e) { return Die($"network error: {e.Message}"); }

if (!resp.IsSuccessStatusCode)
{
    var txt = await resp.Content.ReadAsStringAsync();
    Console.Error.WriteLine($"HTTP {(int)resp.StatusCode} on {httpMethod} {finalUrl}");
    Console.Error.WriteLine(txt);
    return 1;
}

if (mode == "get")
{
    var text = await resp.Content.ReadAsStringAsync();
    if (!string.IsNullOrEmpty(text)) Console.WriteLine(PrettyJson(text));
    return 0;
}
if (mode == "delete" || mode == "reset")
{
    Console.Error.WriteLine($"{httpMethod} {finalUrl} -> {(int)resp.StatusCode}");
    return 0;
}
Console.Error.WriteLine($"{httpMethod} {finalUrl} -> {(int)resp.StatusCode}");
{
    var text = await resp.Content.ReadAsStringAsync();
    if (!string.IsNullOrEmpty(text)) Console.WriteLine(PrettyJson(text));
}
return 0;

async Task<string> DetectRouting()
{
    try
    {
        using var probe = await http.GetAsync($"{baseUrl}/api/v1/schemas");
        return probe.StatusCode == System.Net.HttpStatusCode.OK ? "schema" : "flat";
    }
    catch (HttpRequestException) { return "flat"; }
    catch (TaskCanceledException) { return "flat"; }
}

static string PrettyJson(string text)
{
    try
    {
        var node = JsonNode.Parse(text);
        return node?.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) ?? text;
    }
    catch { return text; }
}

static int Die(string msg, int exitCode = 1)
{
    Console.Error.WriteLine($"apply_policy: {msg}");
    return exitCode;
}

// Validate URL scheme and destination address before making outbound requests.
// Mirrors apply_policy.py's _assert_safe_url. Hostnames pass through here; DNS
// resolution happens inside HttpClient and is not re-checked (DNS rebinding is
// a known limitation in the .NET runtime). (CWE-918, CWE-939)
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
