using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;

namespace Umbraco.Community.Security.WindowsAuthentication.Tests.Server;

/// <summary>The log entries describe requests by names, schemes and shapes, never by values a site would mind sharing.</summary>
[TestFixture]
public class WindowsAuthenticationDiagnosticsTests
{
    [Test]
    public void Describes_a_request_without_any_credential_cookie_or_user_name()
    {
        HttpContext context = WindowsAuthenticationHeadersTests.CreateContext(
            (WindowsAuthenticationDefaults.HeaderName, "Bearer secret-bearer"),
            ("Authorization", "Negotiate secret-negotiate"),
            ("X-Forwarded-For", "203.0.113.7"),
            ("Via", "1.1 secret-proxy"),
            ("Cookie", "__Host-umbAccessToken=secret-cookie; UMB-XSRF-TOKEN=secret-xsrf; other=secret-other"));
        context.Request.Method = HttpMethods.Get;
        context.Request.Protocol = "HTTP/1.1";
        context.Connection.Id = "connection-1";
        context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, @"SECRET\user")], "Negotiate"));
        WindowsAuthenticationSignInTests.SetAuthType(context, "Negotiate");

        string description = WindowsAuthenticationDiagnostics.DescribeRequest(context);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(description, Is.EqualTo(
                "method=GET, protocol=HTTP/1.1, connection=connection-1, authorization=Negotiate, backOfficeHeader=bearer token, "
                + "identities=ClaimsIdentity(Negotiate, authenticated), AUTH_TYPE=Negotiate, proxyHeaders=Via, X-Forwarded-For, "
                + "umbracoCookies=UMB-XSRF-TOKEN, __Host-umbAccessToken"));
            Assert.That(description, Does.Not.Contain("secret").IgnoreCase);
            Assert.That(description, Does.Not.Contain("203.0.113.7"));
        }
    }

    [TestCase(new string[0], "none")]
    [TestCase(new[] { "Negotiate abc" }, "Negotiate")]
    [TestCase(new[] { "NTLM abc", "Bearer def" }, "NTLM, Bearer")]
    [TestCase(new[] { "credential-without-scheme" }, "unknown")]
    [TestCase(new[] { " leading-space" }, "unknown")]
    [TestCase(new[] { "Bear=er abc" }, "unknown")]
    [TestCase(new[] { "Averyveryveryveryveryveryveryveryverylongscheme abc" }, "unknown")]
    [TestCase(new[] { "   " }, "empty")]
    public void Describes_only_the_authorization_schemes(string[] values, string expected)
        => Assert.That(WindowsAuthenticationDiagnostics.DescribeAuthorization(new StringValues(values)), Is.EqualTo(expected));

    [TestCase(new string[0], "none")]
    [TestCase(new[] { "Bearer [redacted]" }, "bearer placeholder")]
    [TestCase(new[] { "bearer eyJhbGciOiJIUzI1NiJ9.e30.sig" }, "bearer token")]
    [TestCase(new[] { "Bearer   " }, "bearer without a token")]
    [TestCase(new[] { "Basic abc" }, "not bearer (Basic)")]
    [TestCase(new[] { "abc" }, "not bearer (unknown)")]
    [TestCase(new[] { "Bearer a", "Bearer b" }, "2 values")]
    public void Describes_the_shape_of_the_backoffice_header(string[] values, string expected)
        => Assert.That(WindowsAuthenticationDiagnostics.DescribeBackOfficeHeader(new StringValues(values)), Is.EqualTo(expected));

    [Test]
    public void Describes_each_identity_by_type_and_authentication_type()
    {
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, "someone")], "Windows"));
        user.AddIdentity(new ClaimsIdentity());
        user.AddIdentity(new ClaimsIdentity([], new string('x', 60)));

        using (Assert.EnterMultipleScope())
        {
            Assert.That(
                WindowsAuthenticationDiagnostics.DescribeIdentities(user),
                Is.EqualTo($"ClaimsIdentity(Windows, authenticated), ClaimsIdentity(none, anonymous), ClaimsIdentity({new string('x', 40)}..., authenticated)"));
            Assert.That(WindowsAuthenticationDiagnostics.DescribeIdentities(null), Is.EqualTo("none"));
            Assert.That(WindowsAuthenticationDiagnostics.DescribeIdentities(new ClaimsPrincipal()), Is.EqualTo("none"));
        }
    }

    [TestCase(null, "no server variables")]
    [TestCase("", "empty")]
    [TestCase("NTLM", "NTLM")]
    public void Describes_the_auth_type_iis_reports(string? authType, string expected)
    {
        var context = new DefaultHttpContext();
        if (authType is not null)
        {
            WindowsAuthenticationSignInTests.SetAuthType(context, authType);
        }

        Assert.That(WindowsAuthenticationDiagnostics.DescribeAuthType(context), Is.EqualTo(expected));
    }

    [Test]
    public void Names_only_the_headers_proxies_and_gateways_add()
    {
        var headers = new HeaderDictionary
        {
            ["X-Forwarded-Proto"] = "https",
            ["x-arr-ssl"] = "on",
            ["X-AppGW-Trace-Id"] = "1",
            ["X-Original-Host"] = "site",
            ["Forwarded"] = "for=1",
            ["X-Custom"] = "1",
            ["Accept"] = "*/*",
        };

        using (Assert.EnterMultipleScope())
        {
            Assert.That(
                WindowsAuthenticationDiagnostics.DescribeProxyHeaders(headers),
                Is.EqualTo("Forwarded, X-AppGW-Trace-Id, x-arr-ssl, X-Forwarded-Proto, X-Original-Host"));
            Assert.That(WindowsAuthenticationDiagnostics.DescribeProxyHeaders(new HeaderDictionary()), Is.EqualTo("none"));
            Assert.That(WindowsAuthenticationDiagnostics.DescribeUmbracoCookies(new DefaultHttpContext().Request.Cookies), Is.EqualTo("none"));
        }
    }
}
