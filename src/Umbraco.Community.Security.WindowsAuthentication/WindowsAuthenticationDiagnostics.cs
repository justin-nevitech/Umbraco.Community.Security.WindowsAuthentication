using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Primitives;

namespace Umbraco.Community.Security.WindowsAuthentication;

/// <summary>
/// Describes what the package saw on a request, for its log entries: enough to tell why a backoffice request was or wasn't relayed,
/// without anything a site would mind sharing.
/// </summary>
/// <remarks>
/// Only names, schemes, counts and shapes are recorded. Header values, tokens, cookie values, user names and IP addresses never are.
/// </remarks>
public static class WindowsAuthenticationDiagnostics
{
    private const string Placeholder = "[redacted]";
    private const int MaxNameLength = 40;

    // Headers that proxies, load balancers, gateways and WAFs commonly add. Only their names are logged.
    private static readonly string[] ProxyHeaderPrefixes = ["X-Forwarded-", "X-Original-", "X-ARR-", "X-AppGW-", "X-Azure-", "X-MS-Forwarded-"];
    private static readonly string[] ProxyHeaderNames = ["Forwarded", "Via", "X-Real-IP", "X-Client-IP", "X-Cluster-Client-IP", "True-Client-IP", "CF-Connecting-IP"];

    public static string DescribeRequest(HttpContext context)
    {
        HttpRequest request = context.Request;
        IHeaderDictionary headers = request.Headers;

        return new StringBuilder()
            .Append("method=").Append(request.Method)
            .Append(", protocol=").Append(request.Protocol)
            .Append(", connection=").Append(context.Connection.Id)
            .Append(", authorization=").Append(DescribeAuthorization(headers.Authorization))
            .Append(", backOfficeHeader=").Append(DescribeBackOfficeHeader(headers[WindowsAuthenticationDefaults.HeaderName]))
            .Append(", identities=").Append(DescribeIdentities(context.User))
            .Append(", AUTH_TYPE=").Append(DescribeAuthType(context))
            .Append(", proxyHeaders=").Append(DescribeProxyHeaders(headers))
            .Append(", umbracoCookies=").Append(DescribeUmbracoCookies(request.Cookies))
            .ToString();
    }

    /// <summary>The scheme of each Authorization value, never the credentials: <c>none</c>, <c>Negotiate</c>, <c>Bearer, NTLM</c>.</summary>
    public static string DescribeAuthorization(StringValues authorization)
        => StringValues.IsNullOrEmpty(authorization) ? "none" : string.Join(", ", authorization.Select(SchemeOf));

    /// <summary>The scheme of an Authorization value, or <c>unknown</c> when it has none, so a bare credential is never logged.</summary>
    public static string SchemeOf(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return "empty";
        }

        int space = value.IndexOf(' ', StringComparison.Ordinal);
        if (space <= 0)
        {
            return "unknown";
        }

        string scheme = value[..space];
        return scheme.Length <= MaxNameLength && scheme.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.') ? scheme : "unknown";
    }

    public static string DescribeBackOfficeHeader(StringValues header)
    {
        if (header.Count == 0)
        {
            return "none";
        }

        if (header.Count > 1)
        {
            return $"{header.Count} values";
        }

        string scheme = SchemeOf(header[0]);
        if (string.Equals(scheme, "Bearer", StringComparison.OrdinalIgnoreCase) is false)
        {
            return $"not bearer ({scheme})";
        }

        string token = header[0]!["Bearer ".Length..].Trim();
        return token.Length == 0 ? "bearer without a token" : token == Placeholder ? "bearer placeholder" : "bearer token";
    }

    /// <summary>Each identity's type, authentication type and whether it is authenticated; never its name or claims.</summary>
    public static string DescribeIdentities(ClaimsPrincipal? user)
    {
        string[] identities = user?.Identities
            .Select(identity => $"{identity.GetType().Name}({Name(identity.AuthenticationType)}, {(identity.IsAuthenticated ? "authenticated" : "anonymous")})")
            .ToArray() ?? [];

        return identities.Length == 0 ? "none" : string.Join(", ", identities);
    }

    /// <summary>IIS in-process reports the authentication method it used in AUTH_TYPE; other hosts have no server variables.</summary>
    public static string DescribeAuthType(HttpContext context)
    {
        IServerVariablesFeature? serverVariables = context.Features.Get<IServerVariablesFeature>();
        if (serverVariables is null)
        {
            return "no server variables";
        }

        string? authType = serverVariables["AUTH_TYPE"];
        return string.IsNullOrEmpty(authType) ? "empty" : Name(authType);
    }

    public static string DescribeProxyHeaders(IHeaderDictionary headers)
    {
        string[] names = headers.Keys
            .Where(name => ProxyHeaderNames.Contains(name, StringComparer.OrdinalIgnoreCase)
                           || ProxyHeaderPrefixes.Any(prefix => name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
            .Order(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        return names.Length == 0 ? "none" : string.Join(", ", names);
    }

    /// <summary>Names of the cookies Umbraco uses (the backoffice keeps its tokens in cookies from Umbraco 17), never their values.</summary>
    public static string DescribeUmbracoCookies(IRequestCookieCollection cookies)
    {
        string[] names = cookies.Keys
            .Where(name => name.Contains("umb", StringComparison.OrdinalIgnoreCase))
            .Order(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        return names.Length == 0 ? "none" : string.Join(", ", names);
    }

    private static string Name(string? value)
        => string.IsNullOrEmpty(value) ? "none" : value.Length <= MaxNameLength ? value : value[..MaxNameLength] + "...";
}
