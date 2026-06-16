// Halo CDR — C# / .NET wrapper for the synchronous v3 CDR API.
// Equivalent to halo_cdr.py for environments without Python.
//
// Run:
//   dotnet run -- {binary|base64} <input> <output-dir> [policy.json] [--policy-name NAME]
//
// Env:
//   HALO_BASE_URL    required, e.g. https://halo.customer.example.com
//   HALO_TOKEN       Bearer JWT (preferred)
//   HALO_BASIC_AUTH  Alternative: "user:pass"
//   HALO_QUERY       Extra query string (e.g. "response-content=noAnalysisReport")
//
// Output layout — <output-dir> is a directory the wrapper writes into using
// the input file's basename:
//   <output-dir>/<input-basename>             rebuilt bytes (see note for 7z/rar)
//   <output-dir>/<input-basename>.report.xml  analysis report (single-file input)
//   <output-dir>/<input-basename>.report.zip  analysis report (archive input —
//                                             a zip of per-file reports + manifest)
//
// 7z and rar inputs are rebuilt as zip by Halo (recompression licensing
// constraint), so the rebuilt-bytes file gets a `.zip` suffix:
//   sample.7z  -> <output-dir>/sample.7z.zip
//   sample.rar -> <output-dir>/sample.rar.zip
// The report filename keeps the original input basename either way.
//
// Special: if <output-dir> is /dev/null, nul, or NUL, the wrapper discards
// output. Useful for verdict-only runs.
//
// Targets net8.0. No external NuGet packages — uses HttpClient + JsonNode +
// System.IO.Compression.

using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;

LoadDotEnv();

const string UserAgent = "halo-protect-skill/1.0";
const int MaxAttempts = 3;
const int ExitPartial = 3;
var nullPaths = new HashSet<string>(StringComparer.Ordinal) { "/dev/null", "nul", "NUL" };

// A successful rebuild is signalled by the X-Processing-Status header. Anything
// else (Failed/Error) means the bytes are NOT a clean rebuild, and HTTP 206
// means "rebuilt with caveats" — neither may be presented as a clean success.
var successStatuses = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "rebuilt", "allowed" };

// Bounds on attacker-controllable response data (env-overridable).
int maxRetryAfter = EnvInt("HALO_MAX_RETRY_AFTER", 60);              // seconds
long maxOutputBytes = EnvInt("HALO_MAX_OUTPUT_BYTES", 256 * 1024 * 1024);
int maxZipEntries = EnvInt("HALO_MAX_ZIP_ENTRIES", 10_000);
int maxCompressionRatio = EnvInt("HALO_MAX_COMPRESSION_RATIO", 200);

string mode, input, outDir;
string? policyFile = null, policyName = null;
bool acceptPartial = false;
var positional = new List<string>();
for (int i = 0; i < args.Length; i++)
{
    var a = args[i];
    if (a == "--policy-name" && i + 1 < args.Length) policyName = args[++i];
    else if (a.StartsWith("--policy-name=", StringComparison.Ordinal))
        policyName = a["--policy-name=".Length..];
    else if (a == "--accept-partial") acceptPartial = true;
    else if (a.StartsWith('-')) return Die($"unknown option: {a}", 2);
    else positional.Add(a);
}
if (positional.Count is < 3 or > 4)
    return Die("usage: dotnet run -- {binary|base64} <input> <output-dir> [policy.json] [--policy-name NAME]", 2);
mode = positional[0];
input = positional[1];
outDir = positional[2];
if (positional.Count == 4) policyFile = positional[3];
if (mode != "binary" && mode != "base64") return Die("mode must be binary|base64", 2);
if (policyFile is not null && policyName is not null)
    return Die("--policy-name and inline policy.json are mutually exclusive; pick one", 2);
if (!File.Exists(input)) return Die($"cannot read input: {input}");
if (policyFile is not null && !File.Exists(policyFile))
    return Die($"cannot read policy file: {policyFile}");

var baseUrl = Environment.GetEnvironmentVariable("HALO_BASE_URL")?.TrimEnd('/');
if (string.IsNullOrEmpty(baseUrl))
    return Die("HALO_BASE_URL not set — see references/auth.md");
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

var basename = Path.GetFileName(input);
// Halo rewraps .7z and .rar inputs as .zip on output (recompression licensing
// constraint). The response zip names both the `clean/` and `report/` entries
// by this output filename, and we write the rebuilt bytes to disk under the
// same name. All other formats round-trip unchanged. See references/api.md.
var outBasename = OutputBasename(basename);
bool discard = nullPaths.Contains(outDir);
string outFile = "", outReport = "", outReportAlt = "", outReportJson = "";
if (!discard)
{
    Directory.CreateDirectory(outDir);
    // Resolve to absolute so any '../' traversal is collapsed and the
    // confirmation prompt the agent shows reflects the real destination.
    // (CWE-22)
    outDir = Path.GetFullPath(outDir);
    outFile = Path.Combine(outDir, outBasename);
    outReport = Path.Combine(outDir, $"{basename}.report.xml");
    // Archive inputs return their report as a nested zip — written with a
    // .report.zip suffix to avoid clashing with the rebuilt <basename>.
    outReportAlt = Path.Combine(outDir, $"{basename}.report.zip");
    // Report-only response with a JSON body (response-content=noRebuiltFile).
    outReportJson = Path.Combine(outDir, $"{basename}.report.json");
}

// Redirects are off by default; HALO_ALLOW_REDIRECTS=1 opts in (load balancers,
// vanity URLs). .NET strips the Authorization header on cross-origin redirects,
// and the ConnectCallback below re-validates the resolved IP on EVERY connection
// — including redirect targets — closing DNS-rebinding and redirect SSRF. (CWE-918)
using var handler = new SocketsHttpHandler
{
    AllowAutoRedirect = Environment.GetEnvironmentVariable("HALO_ALLOW_REDIRECTS") == "1",
    ConnectCallback = async (ctx, ct) =>
    {
        var host = ctx.DnsEndPoint.Host;
        bool allowPrivate = Environment.GetEnvironmentVariable("HALO_ALLOW_PRIVATE_NETWORKS") == "1";
        var addrs = await Dns.GetHostAddressesAsync(host, ct);
        foreach (var a in addrs)
        {
            var reason = IpRefusal(a, allowPrivate);
            if (reason is not null)
                throw new HttpRequestException($"refusing {host} -> {a}: {reason}");
        }
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            // Connect to the validated addresses only (no re-resolution).
            await socket.ConnectAsync(addrs, ctx.DnsEndPoint.Port, ct);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch { socket.Dispose(); throw; }
    },
};
using var http = new HttpClient(handler)
{
    Timeout = TimeSpan.FromSeconds(120),
    // Cap the buffered response so a hostile server can't exhaust memory.
    MaxResponseContentBufferSize = maxOutputBytes,
};
http.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgent);

try
{
    if (mode == "binary") await CallBinary();
    else                  await CallBase64();
    return 0;
}
catch (HaloFailure)
{
    return 1; // already printed
}
catch (Exception e)
{
    // Surface a clean one-line error instead of leaking a stack trace with
    // absolute paths (and possibly in-scope secrets). Covers e.g. the response
    // exceeding MaxResponseContentBufferSize.
    Console.Error.WriteLine($"halo-protect: {Sanitise(e.Message)}");
    return 1;
}

string BuildUrl(string path)
{
    var q = new List<string>();
    if (policyName is not null) q.Add($"policyName={Uri.EscapeDataString(policyName)}");
    var extra = Environment.GetEnvironmentVariable("HALO_QUERY");
    if (!string.IsNullOrEmpty(extra)) q.Add(extra);
    var url = baseUrl + path;
    return q.Count > 0 ? $"{url}?{string.Join("&", q)}" : url;
}

async Task<HttpResponseMessage> SendWithRetry(Func<HttpRequestMessage> build)
{
    for (int attempt = 1; attempt <= MaxAttempts; attempt++)
    {
        HttpResponseMessage resp;
        try
        {
            using var req = build();
            req.Headers.Authorization = authHeader;
            resp = await http.SendAsync(req);
        }
        catch (HttpRequestException e) when (attempt < MaxAttempts)
        {
            Console.Error.WriteLine($"halo-protect: network error, retrying ({attempt + 1}/{MaxAttempts}): {e.Message}");
            await Task.Delay(TimeSpan.FromSeconds(Math.Pow(2, attempt - 1)));
            continue;
        }
        catch (HttpRequestException e)
        {
            Die($"network error after {MaxAttempts} attempts: {e.Message}");
            throw new HaloFailure();
        }

        if (resp.StatusCode == HttpStatusCode.Created
            || resp.StatusCode == HttpStatusCode.PartialContent)
            return resp;

        bool retryable = resp.StatusCode == HttpStatusCode.TooManyRequests
                         || (int)resp.StatusCode >= 500;
        if (retryable && attempt < MaxAttempts)
        {
            Console.Error.WriteLine($"halo-protect: got {(int)resp.StatusCode}, retrying ({attempt + 1}/{MaxAttempts})");
            // Retry-After is server-controlled (Delta or absolute Date). Cap it
            // so a hostile/broken server can't park the client indefinitely.
            var ra = resp.Headers.RetryAfter;
            var requested = ra?.Delta
                            ?? (ra?.Date is { } d ? d - DateTimeOffset.UtcNow : (TimeSpan?)null)
                            ?? TimeSpan.FromSeconds(Math.Pow(2, attempt - 1));
            var cap = TimeSpan.FromSeconds(maxRetryAfter);
            if (requested > cap)
            {
                Console.Error.WriteLine($"halo-protect: capping Retry-After {requested.TotalSeconds:F0}s to {maxRetryAfter}s");
                requested = cap;
            }
            if (requested < TimeSpan.Zero) requested = TimeSpan.Zero;
            resp.Dispose();
            await Task.Delay(requested);
            continue;
        }

        var body = await resp.Content.ReadAsStringAsync();
        Console.Error.WriteLine($"halo-protect: request failed with HTTP {(int)resp.StatusCode}");
        Console.Error.WriteLine(Sanitise(body));
        resp.Dispose();
        throw new HaloFailure();
    }
    throw new HaloFailure();
}

async Task CallBinary()
{
    var url = BuildUrl("/api/v3/cdr-file");
    string? policyText = null;
    if (policyFile is not null)
    {
        policyText = await File.ReadAllTextAsync(policyFile);
        try { _ = JsonNode.Parse(policyText); }
        catch (Exception e) { Die($"policy file {policyFile} is not valid JSON: {e.Message}"); throw new HaloFailure(); }
    }

    using var resp = await SendWithRetry(() =>
    {
        var req = new HttpRequestMessage(HttpMethod.Post, url);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/octet-stream"));
        // Re-open the input stream on every attempt so retries actually retry
        // from the start of the file rather than from EOF.
        var form = new MultipartFormDataContent();
        var fileStream = File.OpenRead(input);
        var fileContent = new StreamContent(fileStream);
        fileContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        form.Add(fileContent, "file", basename);
        if (policyText is not null)
            form.Add(new StringContent(policyText), "ContentManagementPolicy");
        req.Content = form;
        return req;
    });

    var bytes = await resp.Content.ReadAsByteArrayAsync();

    var verdict = ClassifyVerdict(resp, successStatuses);
    // A failed verdict means the bytes are NOT a clean rebuild — save the
    // report but never write them as the cleaned file.
    bool writeClean = verdict != "failed";

    // Verdict-only response: both response-content suppressors set, server
    // returned 2xx with no body. Caller wants the headers (e.g. X-Filetype for
    // file-type detection) — writing a 0-byte file would be misleading.
    if (bytes.Length == 0)
    {
        EchoHeaders(resp);
        Console.Error.WriteLine("halo-protect: verdict-only response (no body) — file-type is in the response headers");
        FinishVerdict(verdict, acceptPartial);
        return;
    }

    string? failureMsg = null;
    var kind = ClassifyBody(resp.Content.Headers.ContentType?.ToString(), bytes);
    if (kind == "xml")
    {
        if (!discard)
        {
            await File.WriteAllBytesAsync(outReport, bytes);
            Console.Error.WriteLine($"halo-protect: report-only response saved to {outReport}");
        }
    }
    else if (kind == "json")
    {
        if (!discard)
        {
            await File.WriteAllBytesAsync(outReportJson, bytes);
            Console.Error.WriteLine($"halo-protect: report-only response saved to {outReportJson}");
        }
    }
    else if (kind == "zip")
    {
        using var ms = new MemoryStream(bytes, writable: false);
        using var zip = new ZipArchive(ms, ZipArchiveMode.Read);
        if (zip.Entries.Count > maxZipEntries)
        {
            Die($"refusing zip response: {zip.Entries.Count} entries exceeds cap {maxZipEntries} (set HALO_MAX_ZIP_ENTRIES to override)");
            throw new HaloFailure();
        }
        // Halo names entries by the OUTPUT filename — adds `.zip` for 7z/rar
        // inputs, unchanged otherwise.
        var cleanEntry = zip.GetEntry($"clean/{outBasename}");
        // Report entry shape depends on input: single-file inputs produce
        // `report/<basename>.report.xml`; archive inputs produce
        // `report/<output_basename>` — itself a zip of per-file reports + manifest.
        var reportXml = zip.GetEntry($"report/{outBasename}.report.xml");
        var reportZip = zip.GetEntry($"report/{outBasename}");
        var reportEntry = reportXml ?? reportZip;
        var reportDest = reportXml is not null ? outReport : outReportAlt;

        async Task WriteEntry(ZipArchiveEntry entry, string dest)
        {
            // entry.Length/CompressedLength come from the (untrusted) zip
            // headers — refuse oversized or bomb-ratio entries before extracting.
            if (entry.Length > maxOutputBytes)
            {
                Die($"refusing zip entry {entry.FullName}: uncompressed size {entry.Length} exceeds cap {maxOutputBytes} (set HALO_MAX_OUTPUT_BYTES to override)");
                throw new HaloFailure();
            }
            if (entry.CompressedLength > 0 && entry.Length / entry.CompressedLength > maxCompressionRatio)
            {
                Die($"refusing zip entry {entry.FullName}: compression ratio exceeds {maxCompressionRatio}:1 (possible decompression bomb)");
                throw new HaloFailure();
            }
            await using var es = entry.Open();
            await using var fs = File.Create(dest);
            await es.CopyToAsync(fs);
        }

        if (cleanEntry is not null)
        {
            if (!discard)
            {
                if (writeClean)
                {
                    await WriteEntry(cleanEntry, outFile);
                    if (outBasename != basename)
                    {
                        Console.Error.WriteLine(
                            $"halo-protect: '{basename}' (7z/rar) was rebuilt as a zip; saved to {outFile}");
                    }
                }
                if (reportEntry is not null) await WriteEntry(reportEntry, reportDest);
            }
        }
        else if (reportEntry is not null)
        {
            // No rebuilt file but a report is present — full failure. Save the
            // report so the user has Halo's explanation; signal failure below.
            if (!discard)
            {
                await WriteEntry(reportEntry, reportDest);
                failureMsg = $"no rebuilt file in response; analysis report saved to {reportDest}";
            }
            else
            {
                failureMsg = "no rebuilt file in response; analysis report present but output discarded";
            }
        }
        else
        {
            throw new InvalidOperationException($"zip response missing clean/{outBasename} and any report");
        }
    }
    else if (kind == "binary" && writeClean && !discard)
    {
        await File.WriteAllBytesAsync(outFile, bytes);
    }

    EchoHeaders(resp);
    if (failureMsg is not null) { Die(failureMsg); throw new HaloFailure(); }
    FinishVerdict(verdict, acceptPartial);
}

async Task CallBase64()
{
    var fileBytes = await File.ReadAllBytesAsync(input);
    var payload = new JsonObject
    {
        ["base64"]   = Convert.ToBase64String(fileBytes),
        ["fileName"] = basename,
        ["password"] = null,
    };
    if (policyFile is not null)
    {
        JsonNode? node;
        try { node = JsonNode.Parse(await File.ReadAllTextAsync(policyFile)); }
        catch (Exception e) { Die($"policy file {policyFile} is not valid JSON: {e.Message}"); throw new HaloFailure(); }
        if (node is null) { Die($"policy file {policyFile} is empty"); throw new HaloFailure(); }
        payload["contentManagementPolicyDetail"] = node;
    }

    var url = BuildUrl("/api/v3/cdr");
    var json = payload.ToJsonString();

    using var resp = await SendWithRetry(() =>
    {
        var req = new HttpRequestMessage(HttpMethod.Post, url);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Content = new StringContent(json, Encoding.UTF8, "application/json");
        return req;
    });

    var responseText = await resp.Content.ReadAsStringAsync();
    JsonNode? doc;
    try { doc = JsonNode.Parse(responseText); }
    catch (Exception e)
    {
        Die($"server returned malformed JSON on success ({(int)resp.StatusCode}): {e.Message}");
        throw new HaloFailure();
    }

    var rebuilt = doc?["rebuiltFile"]?["content"]?.GetValue<string>();
    var reportContent = doc?["analysisReport"]?["content"]?.GetValue<string>();
    // Server tells us the report's content type explicitly — use it to pick
    // .report.xml vs .report.json. Defaults to xml.
    var reportCt = (doc?["analysisReport"]?["contentType"]?.GetValue<string>() ?? "").ToLowerInvariant();
    var fileType = doc?["fileType"]?.GetValue<string>();
    var processingStatus = doc?["processingStatus"]?.GetValue<string>();

    bool partial = resp.StatusCode == HttpStatusCode.PartialContent;
    bool failed = processingStatus is not null && !successStatuses.Contains(processingStatus);
    var verdict = failed ? "failed" : partial ? "partial" : "ok";

    if (!discard)
    {
        if (!string.IsNullOrEmpty(rebuilt) && !failed)
        {
            var decoded = Convert.FromBase64String(rebuilt);
            if (decoded.LongLength > maxOutputBytes)
            {
                Die($"refusing rebuilt file: {decoded.LongLength} bytes exceeds cap {maxOutputBytes} (set HALO_MAX_OUTPUT_BYTES to override)");
                throw new HaloFailure();
            }
            await File.WriteAllBytesAsync(outFile, decoded);
        }
        if (!string.IsNullOrEmpty(reportContent))
        {
            var reportDest = reportCt.Contains("json") ? outReportJson : outReport;
            await File.WriteAllBytesAsync(reportDest, Convert.FromBase64String(reportContent));
            if (string.IsNullOrEmpty(rebuilt))
                Console.Error.WriteLine($"halo-protect: report-only response saved to {reportDest}");
        }
    }
    if (string.IsNullOrEmpty(rebuilt) && string.IsNullOrEmpty(reportContent))
    {
        // Verdict-only: caller requested both suppressors (file-type detection).
        Console.Error.WriteLine("halo-protect: verdict-only response (no body) — file-type is in the response headers");
    }
    Console.Error.WriteLine(
        $"halo-protect: processingId={Sanitise(doc?["processingId"]?.GetValue<string>() ?? "?", 128)} " +
        $"status={Sanitise(processingStatus ?? "unknown", 64)}");
    if (!string.IsNullOrEmpty(fileType))
        Console.Error.WriteLine($"file-type: {Sanitise(fileType, 64)}");
    EchoHeaders(resp);
    FinishVerdict(verdict, acceptPartial);
}

static bool IsZip(byte[] b) =>
    b.Length >= 4 && b[0] == 0x50 && b[1] == 0x4b && b[2] == 0x03 && b[3] == 0x04;

// Halo rewraps .7z and .rar inputs as .zip on output (recompression licensing
// constraint). The response zip names both the `clean/` and `report/` entries
// by this output filename, and we write the rebuilt bytes to disk under the
// same name. All other formats round-trip unchanged. See references/api.md.
static string OutputBasename(string inputBasename)
{
    var lower = inputBasename.ToLowerInvariant();
    if (lower.EndsWith(".7z") || lower.EndsWith(".rar")) return inputBasename + ".zip";
    return inputBasename;
}

// Classify a binary-mode response body as zip / xml / json / binary.
// Content-Type is the primary signal; first-bytes sniff is the fallback for
// servers that mislabel (e.g. application/octet-stream for an XML report when
// HALO_QUERY=response-content=noRebuiltFile is set).
static string ClassifyBody(string? contentType, byte[] bytes)
{
    if (IsZip(bytes)) return "zip";
    var ct = (contentType ?? "").ToLowerInvariant();
    string first4 = bytes.Length >= 4 ? Encoding.ASCII.GetString(bytes, 0, 4) : "";
    int i = 0;
    while (i < bytes.Length && (bytes[i] == 0x20 || bytes[i] == 0x09 || bytes[i] == 0x0a || bytes[i] == 0x0d)) i++;
    byte firstNonSpace = i < bytes.Length ? bytes[i] : (byte)0;
    if (ct.Contains("xml") || first4 == "<?xm") return "xml";
    if (ct.Contains("json") || firstNonSpace == 0x7b /* { */ || firstNonSpace == 0x5b /* [ */) return "json";
    return "binary";
}

static void EchoHeaders(HttpResponseMessage resp)
{
    string? Pick(params string[] names)
    {
        foreach (var n in names)
        {
            if (resp.Headers.TryGetValues(n, out var v)) return string.Join(",", v);
            if (resp.Content.Headers.TryGetValues(n, out var c)) return string.Join(",", c);
        }
        return null;
    }
    // Halo emits these with the X-prefix; legacy deployments drop it. The
    // file-type header is X-Filetype (no hyphen) — x-file-type is a legacy spelling.
    var groups = new (string label, string[] variants)[]
    {
        ("processing-status", new[] { "x-processing-status", "processing-status" }),
        ("processing-id",     new[] { "x-processing-id",     "processing-id" }),
        ("applied-policy",    new[] { "x-applied-policy",    "applied-policy" }),
        ("file-type",         new[] { "x-filetype", "filetype", "x-file-type", "file-type" }),
    };
    foreach (var (label, variants) in groups)
    {
        var v = Pick(variants);
        if (v is not null) Console.Error.WriteLine($"{label}: {Sanitise(v, 256)}");
    }
}

// Translate the verdict into an exit decision shared by both modes.
void FinishVerdict(string verdict, bool acceptPartialArg)
{
    if (verdict == "failed")
        Die("Halo processing-status is not a clean rebuild (Failed/Error): refusing to present output as clean");  // exits 1
    if (verdict == "partial")
    {
        Console.Error.WriteLine("halo-protect: partial content (206) — file rebuilt with caveats. " +
            "Output written; inspect the analysis report. Pass --accept-partial to treat as success.");
        if (!acceptPartialArg) Environment.Exit(ExitPartial);
    }
}

static int Die(string msg, int exitCode = 1)
{
    Console.Error.WriteLine($"halo-protect: {Sanitise(msg)}");
    Environment.Exit(exitCode);
    return exitCode;
}

// Validate URL scheme and destination address before making outbound requests.
// The literal-IP checks run here; hostnames are resolved and re-checked on
// every connection (including redirect targets) by the handler's ConnectCallback,
// closing DNS-rebinding and redirect SSRF. (CWE-918, CWE-939)
//
// Opt-outs (set in the environment):
//   HALO_ALLOW_HTTP=1               permit http:// URLs
//   HALO_ALLOW_PRIVATE_NETWORKS=1   permit RFC1918/loopback (on-prem Halo)
//
// Cloud IMDS / Azure Wireserver are ALWAYS blocked regardless of any flag.
static void AssertSafeUrl(string url)
{
    bool allowHttp = Environment.GetEnvironmentVariable("HALO_ALLOW_HTTP") == "1";
    bool allowPrivate = Environment.GetEnvironmentVariable("HALO_ALLOW_PRIVATE_NETWORKS") == "1";
    if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        Die($"refusing unsafe URL: {url}");
    if (!allowHttp && uri!.Scheme != Uri.UriSchemeHttps)
        Die($"URL scheme must be https (set HALO_ALLOW_HTTP=1 to permit http): {url}");
    if (uri!.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
        Die($"URL scheme must be http or https: {url}");
    if (IPAddress.TryParse(uri.Host, out var addr))
    {
        var reason = IpRefusal(addr, allowPrivate);
        if (reason is not null) Die($"URL targets {reason}: {url}");
    }
}

// Returns a refusal reason for an IP, or null if allowed. Handles IPv4-mapped
// IPv6 (::ffff:127.0.0.1) by checking the embedded IPv4.
static string? IpRefusal(IPAddress addr, bool allowPrivate)
{
    if (addr.IsIPv4MappedToIPv6) addr = addr.MapToIPv4();
    var b = addr.GetAddressBytes();
    if (addr.AddressFamily == AddressFamily.InterNetwork)
    {
        if (b[0] == 169 && b[1] == 254 && b[2] == 169 && b[3] == 254) return "cloud metadata service (IMDS) — always blocked";
        if (b[0] == 168 && b[1] == 63 && b[2] == 129 && b[3] == 16) return "Azure Wireserver — always blocked";
        if (!allowPrivate)
        {
            if (b[0] == 0) return "private/reserved (0.0.0.0/8)";
            if (b[0] == 127) return "private/reserved (loopback)";
            if (b[0] == 10) return "private/reserved (RFC1918)";
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return "private/reserved (RFC1918)";
            if (b[0] == 192 && b[1] == 168) return "private/reserved (RFC1918)";
            if (b[0] == 169 && b[1] == 254) return "private/reserved (link-local)";
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return "private/reserved (RFC6598)";
        }
    }
    else if (addr.AddressFamily == AddressFamily.InterNetworkV6)
    {
        // AWS IMDSv2 IPv6 fd00:ec2::/32 — always blocked.
        if (b[0] == 0xfd && b[1] == 0x00 && b[2] == 0xec && b[3] == 0x02) return "cloud metadata service (IMDS IPv6) — always blocked";
        if (!allowPrivate)
        {
            if (IPAddress.IsLoopback(addr)) return "private/reserved (IPv6 loopback)";
            if (addr.IsIPv6LinkLocal) return "private/reserved (IPv6 link-local)";
            if ((b[0] & 0xfe) == 0xfc) return "private/reserved (IPv6 ULA)";
        }
    }
    return null;
}

static int EnvInt(string name, int dflt)
{
    var raw = Environment.GetEnvironmentVariable(name);
    return int.TryParse(raw, out var n) && n > 0 ? n : dflt;
}

// Strip control/ANSI chars (except tab/newline) and truncate. Response bodies
// and header values are attacker-controllable; echoing them raw lets a hostile
// server inject terminal escapes or flood the logs (CWE-117).
static string Sanitise(string? text, int limit = 4000)
{
    if (string.IsNullOrEmpty(text)) return "";
    var sb = new StringBuilder(text.Length);
    foreach (var ch in text)
        sb.Append(ch == '\t' || ch == '\n' || (ch >= 0x20 && ch != 0x7F) ? ch : '�');
    var s = sb.ToString();
    return s.Length > limit ? s[..limit] + "… [truncated]" : s;
}

// 'rebuilt'/'allowed' = clean; 206 or any other status = not a clean rebuild.
static string ClassifyVerdict(HttpResponseMessage resp, HashSet<string> successStatuses)
{
    string? Pick(params string[] names)
    {
        foreach (var n in names)
        {
            if (resp.Headers.TryGetValues(n, out var v)) return string.Join(",", v);
            if (resp.Content.Headers.TryGetValues(n, out var c)) return string.Join(",", c);
        }
        return null;
    }
    var status = Pick("x-processing-status", "processing-status");
    if (status is not null && !successStatuses.Contains(status)) return "failed";
    if (resp.StatusCode == HttpStatusCode.PartialContent) return "partial";
    return "ok";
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

internal sealed class HaloFailure : Exception { }
