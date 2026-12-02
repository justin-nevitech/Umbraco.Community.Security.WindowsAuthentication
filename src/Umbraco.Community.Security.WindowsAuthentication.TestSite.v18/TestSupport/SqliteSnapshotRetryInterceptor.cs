using System.Data.Common;
using Microsoft.Data.Sqlite;
using NPoco;
using Umbraco.Cms.Core.Composing;
using Umbraco.Cms.Infrastructure.Persistence;
using Umbraco.Cms.Infrastructure.Persistence.FaultHandling;
using Umbraco.Cms.Persistence.Sqlite;
using Umbraco.Cms.Persistence.Sqlite.Interceptors;
using Umbraco.Cms.Persistence.Sqlite.Services;

namespace Umbraco.Community.Security.WindowsAuthentication.TestSite.TestSupport;

/// <summary>
/// Umbraco's SQLite retry policy, except that it does not retry SQLITE_BUSY_SNAPSHOT (extended code 517). That error means the
/// transaction read a snapshot that another connection has since written past, so it can never write; retrying the statement
/// inside it only waits out the retry policy (about ten minutes) before failing anyway. Failing straight away lets the caller
/// start again in a new transaction.
/// </summary>
public sealed class SqliteSnapshotRetryInterceptor : SqliteConnectionInterceptor
{
    private const int SqliteBusySnapshot = 517;

    public override DbConnection OnConnectionOpened(IDatabase database, DbConnection conn)
        => new RetryDbConnection(conn, null, new RetryPolicy(new TransientUnlessSnapshotIsStale(), RetryStrategy.DefaultExponential));

    private sealed class TransientUnlessSnapshotIsStale : ITransientErrorDetectionStrategy
    {
        private readonly SqliteTransientErrorDetectionStrategy _umbraco = new();

        public bool IsTransient(Exception ex)
            => ex is not SqliteException { SqliteExtendedErrorCode: SqliteBusySnapshot } && _umbraco.IsTransient(ex);
    }
}

/// <summary>Replaces Umbraco's SQLite retry interceptor with <see cref="SqliteSnapshotRetryInterceptor"/> while test data is seeded.</summary>
[ComposeAfter(typeof(SqliteComposer))]
public sealed class SqliteSnapshotRetryComposer : IComposer
{
    public void Compose(IUmbracoBuilder builder)
    {
        if (builder.Config.GetSection(TestSiteOptions.SectionName).Get<TestSiteOptions>()?.SeedTestData is not true)
        {
            return;
        }

        ServiceDescriptor? umbraco = builder.Services.FirstOrDefault(service =>
            service.ServiceType == typeof(IProviderSpecificInterceptor) && service.ImplementationType == typeof(SqliteAddRetryPolicyInterceptor));
        if (umbraco is not null)
        {
            builder.Services.Remove(umbraco);
            builder.Services.AddSingleton<IProviderSpecificInterceptor, SqliteSnapshotRetryInterceptor>();
        }
    }
}
