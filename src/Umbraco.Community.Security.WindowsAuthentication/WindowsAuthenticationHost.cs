using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Umbraco.Community.Security.WindowsAuthentication;

/// <summary>
/// How the site is hosted, as far as the application can tell. Logged once when the middleware starts, so a site's log shows
/// which hosting model and IIS settings the package is working with.
/// </summary>
/// <param name="HostingModel">One of the <c>HostingModel</c> constants, or the server's type name when it is none of them.</param>
/// <param name="Server">The <see cref="IServer"/> implementation's type name.</param>
/// <param name="IisAuthentication">
/// The authentication methods IIS reports to the application through <c>ASPNETCORE_IIS_HTTPAUTH</c> (for example
/// <c>windows;anonymous;</c>), or <see langword="null"/> when it reports none.
/// </param>
/// <param name="AutomaticAuthentication">
/// Whether IIS puts the Windows identity on <c>HttpContext.User</c>: <c>IISServerOptions.AutomaticAuthentication</c> in-process,
/// <c>IISOptions.AutomaticAuthentication</c> out-of-process; <see langword="null"/> when not hosted by IIS.
/// </param>
public sealed record WindowsAuthenticationHost(
    string HostingModel,
    string Server,
    string? IisAuthentication,
    bool? AutomaticAuthentication)
{
    public const string IisInProcess = "IIS in-process";
    public const string IisOutOfProcess = "IIS out-of-process";
    public const string Kestrel = "Kestrel";
    public const string HttpSys = "HTTP.sys";

    /// <summary>IIS adds its Windows challenge to 401 responses, so an unhidden backoffice 401 is worth a warning.</summary>
    public bool IsIis => HostingModel is IisInProcess or IisOutOfProcess;

    /// <param name="services">The application's services; any of them may be missing.</param>
    /// <param name="environment">Reads an environment variable, normally <see cref="Environment.GetEnvironmentVariable(string)"/>.</param>
    public static WindowsAuthenticationHost Detect(IServiceProvider services, Func<string, string?> environment)
    {
        string server = services.GetService<IServer>()?.GetType().Name ?? "unknown";

        // The ASP.NET Core Module passes ASPNETCORE_TOKEN to an out-of-process application, which then runs on Kestrel behind IIS.
        string hostingModel = server switch
        {
            "IISHttpServer" => IisInProcess,
            _ when string.IsNullOrEmpty(environment("ASPNETCORE_TOKEN")) is false => IisOutOfProcess,
            "KestrelServerImpl" or "KestrelServer" => Kestrel,
            "MessagePump" => HttpSys,
            _ => server,
        };

        string? iisAuthentication = environment("ASPNETCORE_IIS_HTTPAUTH");

        return hostingModel switch
        {
            IisInProcess => new(hostingModel, server, iisAuthentication, services.GetService<IOptions<IISServerOptions>>()?.Value.AutomaticAuthentication),
            IisOutOfProcess => new(hostingModel, server, iisAuthentication, services.GetService<IOptions<IISOptions>>()?.Value.AutomaticAuthentication),
            _ => new(hostingModel, server, iisAuthentication, null),
        };
    }

    public override string ToString()
        => $"hosting={HostingModel}, server={Server}, iisAuthentication={IisAuthentication ?? "not reported"}, "
           + $"automaticAuthentication={Describe(AutomaticAuthentication)}";

    private static string Describe(bool? value) => value switch
    {
        null => "n/a",
        true => "on",
        false => "off",
    };
}
