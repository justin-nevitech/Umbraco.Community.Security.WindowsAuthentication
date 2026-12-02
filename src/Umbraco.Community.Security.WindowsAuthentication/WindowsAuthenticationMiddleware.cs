using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Umbraco.Community.Security.WindowsAuthentication;

/// <summary>
/// Runs <see cref="WindowsAuthenticationHeaders"/> before routing and authentication, so OpenIddict and any other bearer consumer
/// see the request the backoffice would have sent without the package, and a failed backoffice sign-in behind Windows authentication
/// shows Umbraco's message instead of a Windows credentials prompt. Every other request passes straight through.
/// </summary>
/// <remarks>
/// It also logs what it saw, through <see cref="WindowsAuthenticationDiagnostics"/>, so a site that still gets Windows credentials
/// prompts can tell why: a warning for a backoffice request it could not relay, a warning for a 401 that leaves for the browser
/// unhidden behind IIS, and debug entries for everything else it handled.
/// </remarks>
public sealed class WindowsAuthenticationMiddleware
{
    private static readonly PathString ManagementApiPath = new("/umbraco/management/api");

    // Static backoffice files, and the Delivery API (front-end clients with their own credentials), are not backoffice API calls.
    private static readonly PathString[] UncheckedBackOfficePaths = [new("/umbraco/backoffice"), new("/umbraco/delivery")];

    private readonly RequestDelegate _next;
    private readonly ILogger<WindowsAuthenticationMiddleware> _logger;
    private readonly WindowsAuthenticationHost _host;

    // Without IIS nothing adds a Windows challenge, so an unhidden 401 is just Umbraco's answer.
    private readonly LogLevel _unhiddenUnauthorizedLevel;

    public WindowsAuthenticationMiddleware(RequestDelegate next, ILogger<WindowsAuthenticationMiddleware> logger, IServiceProvider services)
    {
        _next = next;
        _logger = logger;
        _host = WindowsAuthenticationHost.Detect(services, Environment.GetEnvironmentVariable);
        _unhiddenUnauthorizedLevel = _host.IsIis ? LogLevel.Warning : LogLevel.Debug;

        _logger.LogInformation("Windows Authentication relay for the backoffice is active ({Host})", _host);
    }

    public Task InvokeAsync(HttpContext context)
    {
        PathString path = context.Request.Path;

        ResponseCheck? check = null;
        if (IsCheckedBackOfficePath(path) && (_logger.IsEnabled(LogLevel.Debug) || _logger.IsEnabled(_unhiddenUnauthorizedLevel)))
        {
            // Described now, before authentication can replace HttpContext.User. Registered before the callbacks that hide a 401,
            // so it runs after them and sees the status that is actually sent.
            check = new ResponseCheck(this, context, WindowsAuthenticationDiagnostics.DescribeRequest(context));
            context.Response.OnStarting(ResponseCheck.RunAsync, check);
        }

        WindowsAuthenticationHeadersResult result = WindowsAuthenticationHeaders.Apply(context);
        if (check is not null)
        {
            check.Result = result;
        }

        LogResult(context, result);

        if (WindowsAuthenticationHeaders.HideFailedSignInFromHost(context))
        {
            _logger.LogDebug("Backoffice sign-in on {Path}: a 401 response will be sent as 400 so IIS does not add its Windows challenge", path);
        }

        return _next(context);
    }

    private static bool IsCheckedBackOfficePath(PathString path)
        => path.StartsWithSegments(WindowsAuthenticationDefaults.BackOfficePath, StringComparison.OrdinalIgnoreCase)
           && UncheckedBackOfficePaths.Any(excluded => path.StartsWithSegments(excluded, StringComparison.OrdinalIgnoreCase)) is false;

    private void LogResult(HttpContext context, WindowsAuthenticationHeadersResult result)
    {
        PathString path = context.Request.Path;

        switch (result)
        {
            case WindowsAuthenticationHeadersResult.InvalidBackOfficeHeader or WindowsAuthenticationHeadersResult.AuthorizationHeaderInUse:
                if (_logger.IsEnabled(LogLevel.Warning))
                {
                    _logger.LogWarning(
                        "{HeaderName} on {Path}: {Result}. {Reason} Umbraco will reject the request, and behind IIS the browser may prompt for Windows credentials ({Request}; {Host})",
                        WindowsAuthenticationDefaults.HeaderName,
                        path,
                        result,
                        Reason(result, context),
                        WindowsAuthenticationDiagnostics.DescribeRequest(context),
                        _host);
                }

                break;

            case WindowsAuthenticationHeadersResult.NoBackOfficeHeader:
                if (path.StartsWithSegments(ManagementApiPath, StringComparison.OrdinalIgnoreCase) && _logger.IsEnabled(LogLevel.Debug))
                {
                    _logger.LogDebug(
                        "Management API request on {Path} without {HeaderName} ({Request})",
                        path,
                        WindowsAuthenticationDefaults.HeaderName,
                        WindowsAuthenticationDiagnostics.DescribeRequest(context));
                }

                break;

            default:
                if (_logger.IsEnabled(LogLevel.Debug))
                {
                    _logger.LogDebug(
                        "{HeaderName} on {Path}: {Result} ({Request})",
                        WindowsAuthenticationDefaults.HeaderName,
                        path,
                        result,
                        WindowsAuthenticationDiagnostics.DescribeRequest(context));
                }

                break;
        }
    }

    private void LogResponse(ResponseCheck check)
    {
        HttpResponse response = check.Context.Response;
        PathString path = check.Context.Request.Path;

        if (response.Headers.ContainsKey(WindowsAuthenticationDefaults.StatusHeaderName))
        {
            _logger.LogDebug("401 response on {Path} sent as {Status} so IIS does not add its Windows challenge", path, response.StatusCode);
            return;
        }

        if (response.StatusCode != StatusCodes.Status401Unauthorized || _logger.IsEnabled(_unhiddenUnauthorizedLevel) is false)
        {
            return;
        }

        _logger.Log(
            _unhiddenUnauthorizedLevel,
            "401 response on {Path} leaves for the browser unhidden ({Result}). {Reason} Behind IIS it gets a Windows challenge and the browser may prompt for credentials ({Request}; {Host})",
            path,
            check.Result,
            Reason(check.Result, check.Context),
            check.Request,
            _host);
    }

    private static string Reason(WindowsAuthenticationHeadersResult result, HttpContext context) => result switch
    {
        WindowsAuthenticationHeadersResult.AuthorizationHeaderInUse =>
            $"The request also carries an Authorization header ({WindowsAuthenticationDiagnostics.DescribeAuthorization(context.Request.Headers.Authorization)}) "
            + "that the host was not shown to have used for Windows authentication, so the bearer token was not restored.",
        WindowsAuthenticationHeadersResult.InvalidBackOfficeHeader =>
            $"The {WindowsAuthenticationDefaults.HeaderName} header is not a single Bearer value, so it was not restored.",
        WindowsAuthenticationHeadersResult.NoBackOfficeHeader
            when string.Equals(WindowsAuthenticationDiagnostics.DescribeAuthorization(context.Request.Headers.Authorization), "Bearer", StringComparison.OrdinalIgnoreCase) =>
            $"The bearer token arrived in Authorization rather than {WindowsAuthenticationDefaults.HeaderName}, so the client script did not rewrite it: "
            + "check it is installed (window.__umbWindowsAuthentication in the browser console).",
        WindowsAuthenticationHeadersResult.NoBackOfficeHeader =>
            $"The request has no {WindowsAuthenticationDefaults.HeaderName} header. If it is a backoffice API call, check the client script is installed "
            + "(window.__umbWindowsAuthentication in the browser console) and that nothing between the browser and the server (a proxy, WAF or gateway) removes it.",
        _ => string.Empty,
    };

    private sealed class ResponseCheck(WindowsAuthenticationMiddleware middleware, HttpContext context, string request)
    {
        public HttpContext Context { get; } = context;

        public string Request { get; } = request;

        public WindowsAuthenticationHeadersResult Result { get; set; }

        public static Task RunAsync(object state)
        {
            var check = (ResponseCheck)state;
            check.Middleware.LogResponse(check);
            return Task.CompletedTask;
        }

        private WindowsAuthenticationMiddleware Middleware { get; } = middleware;
    }
}
