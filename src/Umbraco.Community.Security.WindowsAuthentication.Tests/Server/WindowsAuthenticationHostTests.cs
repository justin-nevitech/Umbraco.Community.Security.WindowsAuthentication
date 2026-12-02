using System.Runtime.CompilerServices;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;

namespace Umbraco.Community.Security.WindowsAuthentication.Tests.Server;

/// <summary>The hosting model is told apart by the server's type name and the variables the ASP.NET Core Module sets.</summary>
[TestFixture]
public class WindowsAuthenticationHostTests
{
    [Test]
    public void Detects_iis_in_process_and_its_automatic_authentication_setting()
    {
        IServiceProvider services = new ServiceCollection()
            .AddSingleton<IServer, IISHttpServer>()
            .Configure<IISServerOptions>(options => options.AutomaticAuthentication = false)
            .BuildServiceProvider();

        WindowsAuthenticationHost host = WindowsAuthenticationHost.Detect(services, Environment(("ASPNETCORE_IIS_HTTPAUTH", "windows;")));

        Assert.That(host, Is.EqualTo(new WindowsAuthenticationHost(WindowsAuthenticationHost.IisInProcess, "IISHttpServer", "windows;", false)));
        Assert.That(host.IsIis, Is.True);
    }

    [Test]
    public void Detects_iis_out_of_process_from_the_module_token_and_reports_the_iis_integration_setting()
    {
        IServiceProvider services = new ServiceCollection()
            .AddSingleton<IServer, KestrelServerImpl>()
            .Configure<IISOptions>(options => options.AutomaticAuthentication = false)
            .BuildServiceProvider();

        WindowsAuthenticationHost host = WindowsAuthenticationHost.Detect(
            services,
            Environment(("ASPNETCORE_TOKEN", "pairing-token"), ("ASPNETCORE_IIS_HTTPAUTH", "windows;anonymous;")));

        Assert.That(host, Is.EqualTo(new WindowsAuthenticationHost(WindowsAuthenticationHost.IisOutOfProcess, "KestrelServerImpl", "windows;anonymous;", false)));
        Assert.That(host.IsIis, Is.True);
        Assert.That(host.ToString(), Does.Not.Contain("pairing-token"));
    }

    [TestCase(typeof(KestrelServerImpl), WindowsAuthenticationHost.Kestrel)]
    [TestCase(typeof(MessagePump), WindowsAuthenticationHost.HttpSys)]
    [TestCase(typeof(TestServer), "TestServer")]
    public void Detects_other_servers_and_does_not_count_them_as_iis(Type server, string expectedHostingModel)
    {
        IServiceProvider services = new ServiceCollection().AddSingleton(typeof(IServer), server).BuildServiceProvider();

        WindowsAuthenticationHost host = WindowsAuthenticationHost.Detect(services, Environment());

        Assert.That(host, Is.EqualTo(new WindowsAuthenticationHost(expectedHostingModel, server.Name, null, null)));
        Assert.That(host.IsIis, Is.False);
    }

    // The checks above use fakes named after the real servers; these use the real ones, so a rename in ASP.NET Core fails here.
    [Test]
    public async Task Detects_the_real_kestrel_server()
    {
        await using WebApplication app = BuildApp(builder => builder.WebHost.UseKestrelCore());

        WindowsAuthenticationHost host = WindowsAuthenticationHost.Detect(app.Services, Environment());

        Assert.That(host.HostingModel, Is.EqualTo(WindowsAuthenticationHost.Kestrel));
    }

    [Test]
    public async Task Detects_the_real_kestrel_server_behind_iis_out_of_process()
    {
        await using WebApplication app = BuildApp(builder => builder.WebHost.UseKestrelCore());

        WindowsAuthenticationHost host = WindowsAuthenticationHost.Detect(app.Services, Environment(("ASPNETCORE_TOKEN", "pairing-token")));

        Assert.That(host.HostingModel, Is.EqualTo(WindowsAuthenticationHost.IisOutOfProcess));
        Assert.That(host.Server, Is.EqualTo("KestrelServerImpl"));
    }

    [Test]
    [Platform("Win")]
    public async Task Detects_the_real_http_sys_server()
    {
        await using WebApplication app = BuildApp(builder => builder.WebHost.UseHttpSys());

        WindowsAuthenticationHost host = WindowsAuthenticationHost.Detect(app.Services, Environment());

        Assert.That(host.HostingModel, Is.EqualTo(WindowsAuthenticationHost.HttpSys));
    }

    [Test]
    public void Detects_the_real_iis_in_process_server()
    {
        // The IIS server can only be created inside the ASP.NET Core Module, so an uninitialised instance of the real type stands in.
        Type[] servers = typeof(IISServerOptions).Assembly.GetTypes()
            .Where(type => typeof(IServer).IsAssignableFrom(type) && type.IsClass && type.IsAbstract is false)
            .ToArray();
        Assert.That(servers, Has.Length.EqualTo(1), "The IIS assembly should hold one server");

        IServiceProvider services = new ServiceCollection()
            .AddSingleton((IServer)RuntimeHelpers.GetUninitializedObject(servers[0]))
            .BuildServiceProvider();

        WindowsAuthenticationHost host = WindowsAuthenticationHost.Detect(services, Environment());

        Assert.That(host.HostingModel, Is.EqualTo(WindowsAuthenticationHost.IisInProcess));
    }

    [Test]
    public void Copes_without_a_server_or_options()
    {
        WindowsAuthenticationHost host = WindowsAuthenticationHost.Detect(new ServiceCollection().BuildServiceProvider(), Environment(("ASPNETCORE_TOKEN", "x")));

        Assert.That(host, Is.EqualTo(new WindowsAuthenticationHost(WindowsAuthenticationHost.IisOutOfProcess, "unknown", null, null)));
    }

    [Test]
    public void Describes_every_setting()
    {
        var host = new WindowsAuthenticationHost(WindowsAuthenticationHost.IisOutOfProcess, "KestrelServerImpl", null, true);

        Assert.That(
            host.ToString(),
            Is.EqualTo("hosting=IIS out-of-process, server=KestrelServerImpl, iisAuthentication=not reported, automaticAuthentication=on"));
    }

    private static WebApplication BuildApp(Action<WebApplicationBuilder> configure)
    {
        WebApplicationBuilder builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        configure(builder);
        return builder.Build();
    }

    private static Func<string, string?> Environment(params (string Name, string Value)[] variables)
        => name => variables.Where(v => v.Name == name).Select(v => v.Value).FirstOrDefault();

    // Named after the real servers, which are internal to ASP.NET Core.
#pragma warning disable SA1300, IDE1006
    public sealed class IISHttpServer : FakeServer;

    public sealed class KestrelServerImpl : FakeServer;

    public sealed class MessagePump : FakeServer;

    public sealed class TestServer : FakeServer;
#pragma warning restore SA1300, IDE1006

    public abstract class FakeServer : IServer
    {
        public IFeatureCollection Features { get; } = new FeatureCollection();

        public Task StartAsync<TContext>(IHttpApplication<TContext> application, CancellationToken cancellationToken)
            where TContext : notnull => Task.CompletedTask;

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public void Dispose()
        {
        }
    }
}
