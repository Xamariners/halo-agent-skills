// Halo synchronous CDR — minimal C# / .NET example.
//
// Run with:
//   dotnet run -- <input> <output> [policyName] [--accept-partial]
//
// Env:
//   HALO_BASE_URL, HALO_TOKEN
//
// Exit codes:
//   0  clean rebuild
//   3  rebuilt with caveats (206) — pass --accept-partial to treat as success
//   1  any other failure
//
// Targets net8.0+. No external NuGet packages — uses HttpClient + SocketsHttpHandler.

using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;

// Lightweight arg parse: <input> <output> [policy] + --accept-partial flag.
bool acceptPartial = false;
var positional = new List<string>();
foreach (var a in args)
{
    if (a == "--accept-partial") acceptPartial = true;
    else positional.Add(a);
}
if (positional.Count < 2)
{
    Console.Error.WriteLine("Usage: dotnet run -- <input_file> <output_zip> [policyName] [--accept-partial]");
    return 2;
}
var inputPath  = positional[0];
var outputPath = positional[1];
var policyName = positional.Count > 2 ? positional[2] : "default";

var baseUrl = Environment.GetEnvironmentVariable("HALO_BASE_URL")?.TrimEnd('/')
              ?? throw new InvalidOperationException("Set HALO_BASE_URL.");
var token   = Environment.GetEnvironmentVariable("HALO_TOKEN")
              ?? throw new InvalidOperationException("Set HALO_TOKEN.");

var successStatuses = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "rebuilt", "allowed" };
const int ExitPartial = 3;
int  MaxRetryAfter   = EnvInt("HALO_MAX_RETRY_AFTER", 60);
long MaxOutputBytes  = EnvInt("HALO_MAX_OUTPUT_BYTES", 256 * 1024 * 1024);

AssertSafeUrl(baseUrl);

// Redirects are off by default; HALO_ALLOW_REDIRECTS=1 opts in (load balancers,
// vanity URLs). .NET strips Authorization on cross-origin redirects, and the
// ConnectCallback below re-validates the resolved IP on EVERY connection —
// including redirect targets — closing DNS-rebinding and redirect SSRF. (CWE-918)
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
            await socket.ConnectAsync(addrs, ctx.DnsEndPoint.Port, ct);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch { socket.Dispose(); throw; }
    },
};
using var http = new HttpClient(handler)
{
    BaseAddress = new Uri(baseUrl + "/"),
    Timeout = TimeSpan.FromMinutes(5),
    MaxResponseContentBufferSize = MaxOutputBytes,
};
http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
http.DefaultRequestHeaders.Add("x-session-id", Guid.NewGuid().ToString());
http.DefaultRequestHeaders.Add("x-source-product", "halo-skill-template");

var url = $"api/v3/cdr-file?policyName={Uri.EscapeDataString(policyName)}&format=XML";

HttpResponseMessage? resp = null;
try
{
    for (int attempt = 0; attempt < 3; attempt++)
    {
        // Re-open the file each attempt so retries actually retry from the start.
        await using var fileStream = File.OpenRead(inputPath);
        using var form = new MultipartFormDataContent();
        var fileContent = new StreamContent(fileStream);
        fileContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        form.Add(fileContent, "file", Path.GetFileName(inputPath));

        resp = await http.PostAsync(url, form);
        if (resp.StatusCode is HttpStatusCode.Created or HttpStatusCode.PartialContent) break;

        if (resp.StatusCode == HttpStatusCode.TooManyRequests || (int)resp.StatusCode >= 500)
        {
            var ra = resp.Headers.RetryAfter;
            var requested = ra?.Delta
                            ?? (ra?.Date is { } d ? d - DateTimeOffset.UtcNow : (TimeSpan?)null)
                            ?? TimeSpan.FromSeconds(Math.Pow(2, attempt));
            var cap = TimeSpan.FromSeconds(MaxRetryAfter);
            if (requested > cap)
            {
                Console.Error.WriteLine($"[sync_rebuild] capping Retry-After {requested.TotalSeconds:F0}s to {MaxRetryAfter}s");
                requested = cap;
            }
            if (requested < TimeSpan.Zero) requested = TimeSpan.Zero;
            resp.Dispose();
            await Task.Delay(requested);
            continue;
        }

        var body = await resp.Content.ReadAsStringAsync();
        throw new InvalidOperationException(
            $"Halo returned {(int)resp.StatusCode} processing-id="
          + $"{Sanitise(resp.Headers.TryGetValues("x-processing-id", out var pid) ? string.Join(",", pid) : "(none)", 128)} "
          + $"body={Sanitise(body, 500)}");
    }
    if (resp is null) throw new InvalidOperationException("No response.");

    var verdict = ClassifyVerdict(resp, successStatuses);
    var bytes = await resp.Content.ReadAsByteArrayAsync();

    Console.Error.WriteLine(
        $"[sync_rebuild] {(int)resp.StatusCode} processing-status={Sanitise(Hdr(resp, "x-processing-status"), 64)} " +
        $"file-type={Sanitise(Hdr(resp, "x-filetype"), 64)} file-id={Sanitise(Hdr(resp, "x-file-id"), 64)}");

    if (verdict == "failed")
    {
        Console.Error.WriteLine($"[sync_rebuild] Halo verdict is {Hdr(resp, "x-processing-status")}: " +
            "file was NOT rebuilt; refusing to write output as clean.");
        return 1;
    }
    if (bytes.LongLength > MaxOutputBytes)
    {
        Console.Error.WriteLine($"[sync_rebuild] refusing rebuilt file: {bytes.LongLength} bytes exceeds cap {MaxOutputBytes}");
        return 1;
    }
    await File.WriteAllBytesAsync(outputPath, bytes);
    Console.Error.WriteLine($"[sync_rebuild] saved {bytes.Length} bytes -> {outputPath}");

    if (verdict == "partial")
    {
        Console.Error.WriteLine("[sync_rebuild] NOTE: partial rebuild (206) — check the analysis report.");
        if (!acceptPartial) return ExitPartial;
    }
    return 0;
}
catch (Exception e)
{
    // Clean one-line error; never leak a stack trace (may contain secrets/paths).
    Console.Error.WriteLine($"[sync_rebuild] {Sanitise(e.Message)}");
    return 1;
}
finally { resp?.Dispose(); }

// ---------------------------------------------------------------------------

static string Hdr(HttpResponseMessage r, string name)
{
    if (r.Headers.TryGetValues(name, out var v)) return string.Join(",", v);
    if (r.Content.Headers.TryGetValues(name, out var c)) return string.Join(",", c);
    return "";
}

static string ClassifyVerdict(HttpResponseMessage resp, HashSet<string> success)
{
    var status = Hdr(resp, "x-processing-status");
    if (string.IsNullOrEmpty(status))
        status = Hdr(resp, "processing-status");
    if (!string.IsNullOrEmpty(status) && !success.Contains(status)) return "failed";
    if (resp.StatusCode == HttpStatusCode.PartialContent) return "partial";
    return "ok";
}

static int EnvInt(string name, int dflt)
{
    var raw = Environment.GetEnvironmentVariable(name);
    return int.TryParse(raw, out var n) && n > 0 ? n : dflt;
}

static string Sanitise(string? text, int limit = 4000)
{
    if (string.IsNullOrEmpty(text)) return "";
    var sb = new StringBuilder(text.Length);
    foreach (var ch in text)
        sb.Append(ch == '\t' || ch == '\n' || (ch >= 0x20 && ch != 0x7F) ? ch : '�');
    var s = sb.ToString();
    return s.Length > limit ? s[..limit] + "… [truncated]" : s;
}

// Validate URL scheme and destination address before making outbound requests.
// The literal-IP checks run here; hostnames are resolved and re-checked on
// every connection (including redirects) by the handler's ConnectCallback.
// (CWE-918, CWE-939)
//
// Opt-outs (set in the environment):
//   HALO_ALLOW_HTTP=1               permit http:// URLs
//   HALO_ALLOW_PRIVATE_NETWORKS=1   permit RFC1918/loopback (on-prem Halo)
//
// Cloud IMDS / Azure Wireserver are ALWAYS blocked regardless of any flag.
static void AssertSafeUrl(string url)
{
    bool allowHttp    = Environment.GetEnvironmentVariable("HALO_ALLOW_HTTP") == "1";
    bool allowPrivate = Environment.GetEnvironmentVariable("HALO_ALLOW_PRIVATE_NETWORKS") == "1";
    if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        throw new InvalidOperationException($"refusing unsafe URL: {url}");
    if (!allowHttp && uri!.Scheme != Uri.UriSchemeHttps)
        throw new InvalidOperationException($"URL scheme must be https (set HALO_ALLOW_HTTP=1 to permit http): {url}");
    if (uri!.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
        throw new InvalidOperationException($"URL scheme must be http or https: {url}");
    if (IPAddress.TryParse(uri.Host, out var addr))
    {
        var reason = IpRefusal(addr, allowPrivate);
        if (reason is not null)
            throw new InvalidOperationException($"URL targets {reason}: {url}");
    }
}

// Refusal reason for an IP, or null if allowed. Handles IPv4-mapped IPv6.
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
