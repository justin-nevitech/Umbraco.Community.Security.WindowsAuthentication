using Microsoft.Playwright;
using Umbraco.Community.Security.WindowsAuthentication.PlaywrightTests.Infrastructure;

// Every fixture shares one site and one browser per hosting model; both are started on first use. A browser per hosting model keeps
// one host's tests (unanswered Windows challenges, open SignalR connections) from affecting another host's in the same run.
namespace Umbraco.Community.Security.WindowsAuthentication.PlaywrightTests;

[SetUpFixture]
public class PlaywrightTestRun
{
    private static readonly Dictionary<Hosting, Lazy<Task<TestSiteHost>>> Hosts = new();
    private static readonly Dictionary<Hosting, Lazy<Task<IBrowser>>> Browsers = new();
    private static readonly Lock Gate = new();
    private static IPlaywright? _playwright;

    public static Task<IBrowser> GetBrowserAsync(Hosting hosting)
    {
        lock (Gate)
        {
            if (Browsers.TryGetValue(hosting, out Lazy<Task<IBrowser>>? browser) is false)
            {
                browser = new Lazy<Task<IBrowser>>(() => _playwright!.Chromium.LaunchAsync(new BrowserTypeLaunchOptions
                {
                    Channel = Environment.GetEnvironmentVariable("BROWSER_CHANNEL") ?? "msedge",
                    Headless = Environment.GetEnvironmentVariable("HEADED") is null,
                    // A headless browser can't show a credentials prompt, so allow integrated Windows authentication for localhost.
                    Args = ["--auth-server-allowlist=localhost"],
                }));
                Browsers[hosting] = browser;
            }

            return browser.Value;
        }
    }

    public static Task<TestSiteHost> GetHostAsync(Hosting hosting)
    {
        lock (Gate)
        {
            if (Hosts.TryGetValue(hosting, out Lazy<Task<TestSiteHost>>? host) is false)
            {
                host = new Lazy<Task<TestSiteHost>>(async () =>
                {
                    TestSiteHost site = TestSiteHost.Create(hosting);
                    TestContext.Progress.WriteLine($"Starting {hosting} test site in {site.RunDirectory}");
                    await site.StartAsync();
                    TestContext.Progress.WriteLine($"{hosting} test site running at {site.BaseUrl}");
                    return site;
                });
                Hosts[hosting] = host;
            }

            return host.Value;
        }
    }

    [OneTimeSetUp]
    public async Task StartPlaywright() => _playwright = await Playwright.CreateAsync();

    [OneTimeTearDown]
    public async Task StopEverything()
    {
        foreach (Lazy<Task<TestSiteHost>> host in Hosts.Values.Where(h => h.IsValueCreated))
        {
            if (host.Value.IsCompletedSuccessfully)
            {
                await host.Value.Result.DisposeAsync();
            }
        }

        foreach (Lazy<Task<IBrowser>> browser in Browsers.Values.Where(b => b.IsValueCreated))
        {
            if (browser.Value.IsCompletedSuccessfully)
            {
                await browser.Value.Result.CloseAsync();
            }
        }

        _playwright?.Dispose();
    }
}
