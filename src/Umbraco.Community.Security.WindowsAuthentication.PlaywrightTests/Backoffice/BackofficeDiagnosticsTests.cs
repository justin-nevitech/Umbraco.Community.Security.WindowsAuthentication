using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Playwright;
using Umbraco.Community.Security.WindowsAuthentication.PlaywrightTests.Infrastructure;

namespace Umbraco.Community.Security.WindowsAuthentication.PlaywrightTests.Backoffice;

/// <summary>
/// What the package logs on a real site, and what the client script reports in the browser, so a site that still gets Windows
/// credentials prompts can tell why.
/// </summary>
public partial class BackofficeDiagnosticsTests(Hosting hosting) : PlaywrightTest(hosting)
{
    private const string EchoPath = "/umbraco/windows-authentication/api/v1/echo";

    // Sends the backoffice's bearer value to the echo API the way a backoffice package would; the client script moves it to X-Umb-Authorization.
    private const string EchoScript = """
        async () => {
            const { umbHttpClient } = await import('@umbraco-cms/backoffice/http-client');
            const token = await umbHttpClient.getConfig().auth();
            const response = await fetch('/umbraco/windows-authentication/api/v1/echo?source=diagnostics', { headers: { Authorization: `Bearer ${token}` }, credentials: 'include' });
            return response.status;
        }
        """;

    [Test]
    public void Startup_log_names_the_hosting_model_and_iis_settings()
    {
        string? host = Site.ReadPackageLogEntries()
            .Where(entry => Template(entry).StartsWith("Windows Authentication relay for the backoffice is active", StringComparison.Ordinal))
            .Select(entry => entry.GetProperty("Host").GetString())
            .FirstOrDefault();

        string expected = Hosting switch
        {
            Hosting.Kestrel => "hosting=Kestrel, server=KestrelServerImpl, iisAuthentication=not reported, automaticAuthentication=n/a",
            Hosting.IisExpressWindowsAuth => "hosting=IIS in-process, server=IISHttpServer, iisAuthentication=windows;, automaticAuthentication=on",
            Hosting.IisExpressWindowsAuthOutOfProcess => "hosting=IIS out-of-process, server=KestrelServerImpl, iisAuthentication=windows;, automaticAuthentication=on",
            _ => throw new ArgumentOutOfRangeException(nameof(Hosting)),
        };

        Assert.That(host, Is.EqualTo(expected));
    }

    [Test]
    public async Task A_backoffice_header_removed_on_the_way_is_reported_by_the_server_and_the_browser()
    {
        IBrowserContext context = await NewBrowserContextAsync();
        try
        {
            BackofficeSession session = await BackofficeSession.SignInAsync(Site, context);
            var warnings = new ConcurrentQueue<string>();
            session.Page.Console += (_, message) =>
            {
                if (message.Type == "warning")
                {
                    warnings.Enqueue(message.Text);
                }
            };

            // Stands in for a proxy, WAF or gateway that drops headers it doesn't know.
            await context.RouteAsync($"**{EchoPath}*", async route =>
            {
                Dictionary<string, string> headers = (await route.Request.AllHeadersAsync())
                    .Where(header => header.Key.StartsWith(':') is false && header.Key.Equals("x-umb-authorization", StringComparison.OrdinalIgnoreCase) is false)
                    .ToDictionary();
                await route.ContinueAsync(new RouteContinueOptions { Headers = headers });
            });

            DateTimeOffset since = DateTimeOffset.UtcNow.AddSeconds(-1);
            int? status = null;
            if (Site.UsesWindowsAuthentication)
            {
                // Behind IIS the unhidden 401 carries a Windows challenge and a headless browser waits for credentials, so don't wait for it.
                await session.Page.EvaluateAsync($"() => {{ ({EchoScript})(); }}");
            }
            else
            {
                status = (await session.EvaluateAsync(EchoScript)).GetInt32();
            }

            JsonElement? logged = await WaitForLogEntryAsync(
                entry => Template(entry).StartsWith("401 response on {Path} leaves for the browser unhidden", StringComparison.Ordinal)
                         && entry.GetProperty("Path").GetString() == EchoPath
                         && DateTimeOffset.Parse(entry.GetProperty("@t").GetString()!) >= since);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(logged, Is.Not.Null, "The server logs the unhidden 401");
                if (logged is { } entry)
                {
                    Assert.That(entry.GetProperty("Result").GetString(), Is.EqualTo("NoBackOfficeHeader"));
                    Assert.That(entry.GetProperty("Reason").GetString(), Does.Contain("proxy, WAF or gateway"));
                    Assert.That(Level(entry), Is.EqualTo(Site.UsesWindowsAuthentication ? "Warning" : "Debug"), "Only behind IIS is an unhidden 401 worth a warning");
                }

                Assert.That(session.Network.BearerRequests, Is.Empty, "No bearer header reaches the wire");

                if (status is not null)
                {
                    int notHidden = await session.Page.EvaluateAsync<int>("() => window.__umbWindowsAuthentication.unauthorizedNotHidden");
                    Assert.That(status, Is.EqualTo(401));
                    Assert.That(notHidden, Is.GreaterThan(0), "The client script counts the unhidden 401");
                    Assert.That(warnings, Has.Some.StartsWith($"[WindowsAuthentication] {EchoPath} returned 401"), "The client script warns in the console");
                }
            }
        }
        finally
        {
            await context.CloseAsync();
        }
    }

    [Test]
    public async Task Package_log_entries_hold_no_credentials_cookies_user_names_or_addresses()
    {
        IBrowserContext context = await NewBrowserContextAsync();
        string[] cookieValues;
        try
        {
            BackofficeSession session = await BackofficeSession.SignInAsync(Site, context);
            Assert.That((await session.EvaluateAsync(EchoScript)).GetInt32(), Is.EqualTo(200), "A relayed request, so there are entries to check");
            cookieValues = (await context.CookiesAsync()).Select(cookie => cookie.Value).Where(value => value.Length >= 8).ToArray();
        }
        finally
        {
            await context.CloseAsync();
        }

        // Only the text the package writes: the message template and the properties it names. Every entry also carries the machine
        // name, process and thread from Umbraco's enrichers.
        string[] written = Site.ReadPackageLogEntries()
            .Select(entry => string.Join(
                "\n",
                PropertyNames(Template(entry))
                    .Select(name => entry.TryGetProperty(name, out JsonElement value) ? value.ToString() : string.Empty)
                    .Prepend(Template(entry))
                    .Append(entry.TryGetProperty("@x", out JsonElement exception) ? exception.GetString() : string.Empty)))
            .ToArray();

        // Labels only: a failure must not print the values it found.
        (string Label, string Value)[] secrets =
        [
            .. cookieValues.Select((value, i) => ($"cookie value {i + 1}", value)),
            ("admin email", TestSiteHost.AdminEmail),
            ("admin password", TestSiteHost.AdminPassword),
            ("Windows user name", Environment.UserName),
            ("Windows account", $@"{Environment.UserDomainName}\{Environment.UserName}"),
            ("loopback IPv4 address", "127.0.0.1"),
        ];

        string[] leaks = secrets
            .Where(secret => secret.Value.Length >= 3 && written.Any(text => text.Contains(secret.Value, StringComparison.OrdinalIgnoreCase)))
            .Select(secret => secret.Label)
            .ToArray();

        using (Assert.EnterMultipleScope())
        {
            Assert.That(written.Count(text => text.Contains("{Request}", StringComparison.Ordinal)), Is.GreaterThan(0), "Entries describing requests were logged");
            Assert.That(cookieValues, Is.Not.Empty, "The backoffice session's cookies were read");
            Assert.That(leaks, Is.Empty, "The package's log entries must not hold these");
        }
    }

    private async Task<JsonElement?> WaitForLogEntryAsync(Func<JsonElement, bool> match)
    {
        for (int attempt = 0; attempt < 60; attempt++)
        {
            foreach (JsonElement entry in Site.ReadPackageLogEntries())
            {
                if (match(entry))
                {
                    return entry;
                }
            }

            await Task.Delay(TimeSpan.FromSeconds(1));
        }

        return null;
    }

    private static string Template(JsonElement entry) => entry.TryGetProperty("@mt", out JsonElement template) ? template.GetString() ?? string.Empty : string.Empty;

    private static string Level(JsonElement entry) => entry.TryGetProperty("@l", out JsonElement level) ? level.GetString() ?? "Information" : "Information";

    private static IEnumerable<string> PropertyNames(string template) => PropertyPattern().Matches(template).Select(match => match.Groups[1].Value).Distinct();

    [GeneratedRegex(@"\{@?([A-Za-z0-9_]+)(?:[,:][^}]*)?\}")]
    private static partial Regex PropertyPattern();
}
