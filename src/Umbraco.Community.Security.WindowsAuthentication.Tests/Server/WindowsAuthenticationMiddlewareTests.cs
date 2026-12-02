using System.Security.Claims;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Umbraco.Community.Security.WindowsAuthentication.Tests.Server;

[TestFixture]
public class WindowsAuthenticationMiddlewareTests
{
    private const string HeaderName = WindowsAuthenticationDefaults.HeaderName;

    [Test]
    public async Task Restores_the_header_before_calling_the_next_middleware()
    {
        HttpContext context = WindowsAuthenticationHeadersTests.CreateContext((HeaderName, "Bearer abc"));
        string? seenAuthorization = null;
        var calls = 0;
        WindowsAuthenticationMiddleware middleware = CreateMiddleware(
            ctx =>
            {
                calls++;
                seenAuthorization = ctx.Request.Headers.Authorization;
                return Task.CompletedTask;
            },
            new ListLogger());

        await middleware.InvokeAsync(context);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(calls, Is.EqualTo(1));
            Assert.That(seenAuthorization, Is.EqualTo("Bearer abc"));
        }
    }

    [Test]
    public void Logs_the_detected_host_once_when_created()
    {
        var logger = new ListLogger(clearAfterConstruction: false);

        CreateMiddleware(_ => Task.CompletedTask, logger, iis: true);

        Assert.That(logger.Entries, Has.Count.EqualTo(1));
        Assert.That(logger.Entries[0].Level, Is.EqualTo(LogLevel.Information));
        Assert.That(logger.Entries[0].Message, Does.Contain("hosting=IIS in-process"));
    }

    [TestCase(null, LogLevel.Debug, "without X-Umb-Authorization", TestName = "No backoffice header on a Management API request")]
    [TestCase("Bearer abc", LogLevel.Debug, nameof(WindowsAuthenticationHeadersResult.Restored), TestName = "Restored")]
    [TestCase("Basic abc", LogLevel.Warning, nameof(WindowsAuthenticationHeadersResult.InvalidBackOfficeHeader), TestName = "Invalid backoffice header")]
    public async Task Calls_next_once_with_the_same_context_and_logs_what_it_did(string? headerValue, LogLevel expectedLevel, string expectedText)
    {
        HttpContext context = headerValue is null
            ? WindowsAuthenticationHeadersTests.CreateContext(("Authorization", "Bearer front-end-secret"))
            : WindowsAuthenticationHeadersTests.CreateContext((HeaderName, headerValue));
        var logger = new ListLogger();
        var contexts = new List<HttpContext>();
        WindowsAuthenticationMiddleware middleware = CreateMiddleware(
            ctx =>
            {
                contexts.Add(ctx);
                return Task.CompletedTask;
            },
            logger);

        await middleware.InvokeAsync(context);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(contexts, Is.EqualTo(new[] { context }));
            Assert.That(logger.Entries, Has.Count.EqualTo(1));
            Assert.That(logger.Entries[0].Level, Is.EqualTo(expectedLevel));
            Assert.That(logger.Entries[0].Message, Does.Contain(expectedText));
            Assert.That(logger.Entries[0].Message, Does.Not.Contain("abc").And.Not.Contain("secret"), "Credentials are never logged");
        }
    }

    [Test]
    public async Task Logs_nothing_for_a_request_outside_the_management_api_without_the_backoffice_header()
    {
        HttpContext context = WindowsAuthenticationHeadersTests.CreateContext(("Authorization", "Bearer front-end"));
        context.Request.Path = "/api/front-end";
        var logger = new ListLogger();

        await CreateMiddleware(_ => Task.CompletedTask, logger, iis: true).InvokeAsync(context);
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        await StartResponseAsync(context);

        Assert.That(logger.Entries, Is.Empty);
    }

    [Test]
    public async Task Logs_and_leaves_alone_a_backoffice_header_outside_the_backoffice_path()
    {
        HttpContext context = WindowsAuthenticationHeadersTests.CreateContext((HeaderName, "Bearer abc"));
        context.Request.Path = "/api/front-end";
        var logger = new ListLogger();
        string? seenAuthorization = "not called";
        WindowsAuthenticationMiddleware middleware = CreateMiddleware(
            ctx =>
            {
                seenAuthorization = ctx.Request.Headers.Authorization;
                return Task.CompletedTask;
            },
            logger);

        await middleware.InvokeAsync(context);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(seenAuthorization, Is.Null.Or.Empty, "The header is not relayed outside /umbraco");
            Assert.That(logger.Entries, Has.Count.EqualTo(1));
            Assert.That(logger.Entries[0].Message, Does.Contain(nameof(WindowsAuthenticationHeadersResult.OutsideBackOfficePath)));
        }
    }

    [Test]
    public void Returns_the_task_from_next()
    {
        var tcs = new TaskCompletionSource();
        WindowsAuthenticationMiddleware middleware = CreateMiddleware(_ => tcs.Task, new ListLogger());

        Task task = middleware.InvokeAsync(new DefaultHttpContext());

        Assert.That(task, Is.SameAs(tcs.Task));
    }

    [TestCase("NTLM", 400)]
    [TestCase(null, 401)]
    public async Task Hides_a_failed_sign_in_only_behind_windows_authentication_and_logs_it(string? authType, int expectedStatus)
    {
        HttpContext context = WindowsAuthenticationHeadersTests.CreateContext();
        context.Request.Method = HttpMethods.Post;
        context.Request.Path = WindowsAuthenticationDefaults.BackOfficeLoginPath;
        if (authType is not null)
        {
            WindowsAuthenticationSignInTests.SetAuthType(context, authType);
        }

        var logger = new ListLogger();
        var calls = 0;
        WindowsAuthenticationMiddleware middleware = CreateMiddleware(
            _ =>
            {
                calls++;
                return Task.CompletedTask;
            },
            logger);

        await middleware.InvokeAsync(context);
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        await StartResponseAsync(context);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(calls, Is.EqualTo(1));
            Assert.That(context.Response.StatusCode, Is.EqualTo(expectedStatus));
            Assert.That(logger.Entries.Any(e => e.Message.StartsWith("Backoffice sign-in", StringComparison.Ordinal)), Is.EqualTo(authType is not null));
            Assert.That(logger.Entries.All(e => e.Level == LogLevel.Debug), Is.True, "Without IIS an unhidden 401 is only a debug entry");
        }
    }

    [Test]
    public async Task Warns_when_a_windows_authorization_header_the_host_did_not_vouch_for_keeps_the_bearer_token_out()
    {
        HttpContext context = WindowsAuthenticationHeadersTests.CreateContext((HeaderName, "Bearer secret-token"), ("Authorization", "Negotiate secret-negotiate"));
        WindowsAuthenticationSignInTests.SetAuthType(context, string.Empty);
        var logger = new ListLogger();

        await CreateMiddleware(_ => Task.CompletedTask, logger).InvokeAsync(context);

        LogEntry warning = logger.Entries.Single(e => e.Level == LogLevel.Warning);
        using (Assert.EnterMultipleScope())
        {
            Assert.That(warning.Message, Does.Contain(nameof(WindowsAuthenticationHeadersResult.AuthorizationHeaderInUse)));
            Assert.That(warning.Message, Does.Contain("authorization=Negotiate"));
            Assert.That(warning.Message, Does.Contain("backOfficeHeader=bearer token"));
            Assert.That(warning.Message, Does.Contain("identities=ClaimsIdentity(none, anonymous)"));
            Assert.That(warning.Message, Does.Contain("AUTH_TYPE=empty"));
            Assert.That(warning.Message, Does.Contain("hosting="));
            Assert.That(warning.Message, Does.Not.Contain("secret"), "Credentials are never logged");
        }
    }

    [TestCase(null, "has no X-Umb-Authorization header", TestName = "No credentials at all")]
    [TestCase("Bearer secret", "arrived in Authorization rather than X-Umb-Authorization", TestName = "Bearer token the client script did not move")]
    public async Task Warns_behind_iis_about_a_backoffice_401_that_leaves_unhidden(string? authorization, string expectedReason)
    {
        HttpContext context = authorization is null
            ? WindowsAuthenticationHeadersTests.CreateContext()
            : WindowsAuthenticationHeadersTests.CreateContext(("Authorization", authorization));
        context.Request.Path = "/umbraco/management/api/v1/user/current";
        var logger = new ListLogger();

        await CreateMiddleware(_ => Task.CompletedTask, logger, iis: true).InvokeAsync(context);
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        await StartResponseAsync(context);

        LogEntry warning = logger.Entries.Single(e => e.Level == LogLevel.Warning);
        using (Assert.EnterMultipleScope())
        {
            Assert.That(warning.Message, Does.StartWith("401 response on /umbraco/management/api/v1/user/current leaves for the browser unhidden (NoBackOfficeHeader)"));
            Assert.That(warning.Message, Does.Contain(expectedReason));
            Assert.That(warning.Message, Does.Not.Contain("secret"), "Credentials are never logged");
        }
    }

    [Test]
    public async Task Only_logs_an_unhidden_401_at_debug_level_without_iis()
    {
        HttpContext context = WindowsAuthenticationHeadersTests.CreateContext();
        var logger = new ListLogger();

        await CreateMiddleware(_ => Task.CompletedTask, logger, iis: false).InvokeAsync(context);
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        await StartResponseAsync(context);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(logger.Entries.Any(e => e.Message.Contains("leaves for the browser unhidden", StringComparison.Ordinal)), Is.True);
            Assert.That(logger.Entries.All(e => e.Level == LogLevel.Debug), Is.True);
        }
    }

    [Test]
    public async Task Describes_the_request_as_it_was_before_authentication_replaced_the_user()
    {
        HttpContext context = WindowsAuthenticationHeadersTests.CreateContext();
        context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, @"DOMAIN\user")], "NTLM"));
        var logger = new ListLogger();

        await CreateMiddleware(
                ctx =>
                {
                    ctx.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, "admin")], "UmbracoBackOffice"));
                    ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                    return Task.CompletedTask;
                },
                logger,
                iis: true)
            .InvokeAsync(context);
        await StartResponseAsync(context);

        string warning = logger.Entries.Single(e => e.Level == LogLevel.Warning).Message;
        using (Assert.EnterMultipleScope())
        {
            Assert.That(warning, Does.Contain("identities=ClaimsIdentity(NTLM, authenticated)"));
            Assert.That(warning, Does.Not.Contain("UmbracoBackOffice"));
            Assert.That(warning, Does.Not.Contain("DOMAIN").And.Not.Contain("admin"), "User names are never logged");
        }
    }

    [Test]
    public async Task Logs_a_hidden_401_at_debug_level_and_does_not_warn()
    {
        HttpContext context = WindowsAuthenticationHeadersTests.CreateContext((HeaderName, "Bearer abc"));
        var logger = new ListLogger();

        await CreateMiddleware(_ => Task.CompletedTask, logger, iis: true).InvokeAsync(context);
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        await StartResponseAsync(context);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(context.Response.StatusCode, Is.EqualTo(StatusCodes.Status403Forbidden));
            Assert.That(logger.Entries.Any(e => e.Message == "401 response on /umbraco/management/api/v1/test sent as 403 so IIS does not add its Windows challenge"), Is.True);
            Assert.That(logger.Entries.All(e => e.Level == LogLevel.Debug), Is.True);
        }
    }

    [TestCase(200)]
    [TestCase(403)]
    [TestCase(500)]
    public async Task Does_not_log_other_responses(int status)
    {
        HttpContext context = WindowsAuthenticationHeadersTests.CreateContext();
        context.Request.Path = "/umbraco/serverEventHub/negotiate";
        var logger = new ListLogger();

        await CreateMiddleware(_ => Task.CompletedTask, logger, iis: true).InvokeAsync(context);
        context.Response.StatusCode = status;
        await StartResponseAsync(context);

        Assert.That(logger.Entries, Is.Empty);
    }

    [TestCase("/umbraco/delivery/api/v2/content")]
    [TestCase("/umbraco/backoffice/abc/apps/app/app.element.js")]
    [TestCase("/UMBRACO/Delivery/api/v2/content")]
    public async Task Does_not_check_responses_from_the_delivery_api_or_static_backoffice_files(string path)
    {
        HttpContext context = WindowsAuthenticationHeadersTests.CreateContext();
        context.Request.Path = path;
        var logger = new ListLogger();

        await CreateMiddleware(_ => Task.CompletedTask, logger, iis: true).InvokeAsync(context);
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;

        using (Assert.EnterMultipleScope())
        {
            Assert.That(ResponseFeature(context).StartingCallbacks, Is.Zero);
            Assert.That(logger.Entries, Is.Empty);
        }
    }

    [Test]
    public async Task Does_not_check_responses_when_logging_is_off()
    {
        HttpContext context = WindowsAuthenticationHeadersTests.CreateContext();
        var logger = new ListLogger { MinimumLevel = LogLevel.None };

        await CreateMiddleware(_ => Task.CompletedTask, logger, iis: true).InvokeAsync(context);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(ResponseFeature(context).StartingCallbacks, Is.Zero);
            Assert.That(logger.Entries, Is.Empty);
        }
    }

    private static WindowsAuthenticationMiddleware CreateMiddleware(RequestDelegate next, ListLogger logger, bool iis = false)
    {
        var services = new ServiceCollection();
        if (iis)
        {
            services.AddSingleton<IServer, WindowsAuthenticationHostTests.IISHttpServer>();
        }

        var middleware = new WindowsAuthenticationMiddleware(next, logger, services.BuildServiceProvider());
        if (logger.ClearAfterConstruction)
        {
            logger.Entries.Clear();
        }

        return middleware;
    }

    private static WindowsAuthenticationHeadersTests.StartingResponseFeature ResponseFeature(HttpContext context)
        => (WindowsAuthenticationHeadersTests.StartingResponseFeature)context.Features.Get<IHttpResponseFeature>()!;

    private static Task StartResponseAsync(HttpContext context) => ResponseFeature(context).StartAsync();

    private sealed record LogEntry(LogLevel Level, string Message);

    private sealed class ListLogger(bool clearAfterConstruction = true) : ILogger<WindowsAuthenticationMiddleware>
    {
        public bool ClearAfterConstruction { get; } = clearAfterConstruction;

        public LogLevel MinimumLevel { get; init; } = LogLevel.Trace;

        public List<LogEntry> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None && logLevel >= MinimumLevel;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel))
            {
                Entries.Add(new LogEntry(logLevel, formatter(state, exception)));
            }
        }
    }
}
