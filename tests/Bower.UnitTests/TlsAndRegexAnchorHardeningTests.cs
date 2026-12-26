using System.Security.Authentication;
using Bower.Agent.Cloud;
using Bower.Cli.Commands;
using Bower.Collector;
using Bower.Source.WindowsEventLog;

namespace Bower.UnitTests;

public sealed class TlsAndRegexAnchorHardeningTests
{
    [Fact]
    public void HttpHandlers_EnforceTls12AndTls13()
    {
        using SocketsHttpHandler cliHandler = CliOptions.CreateDefaultHandler();
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, cliHandler.SslOptions.EnabledSslProtocols);
        Assert.Equal(TimeSpan.FromMinutes(10), cliHandler.PooledConnectionLifetime);

        using SocketsHttpHandler msCloudHandler = MicrosoftCloudRoutes.CreateHttpHandler();
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, msCloudHandler.SslOptions.EnabledSslProtocols);
    }

    [Fact]
    public void WecAndCloudRegexes_RejectTrailingNewlineBypass()
    {
        WindowsEventSubscriptionOptions subscription = new(
            "security-logon",
            "Security",
            [4624, 4625],
            "windows-security-logon",
            0);

        Assert.Throws<ArgumentException>(() => WecSubscription.Generate(
            subscription,
            new WecSubscriptionOptions(SubscriptionId: "bower-wec\n")));

        Assert.Throws<ArgumentException>(() => WecSubscription.Generate(
            subscription,
            new WecSubscriptionOptions(AllowedSourceDomainComputers: WecSubscription.DefaultDomainComputers + "\n")));

        Assert.Throws<ArgumentException>(() => WecSubscription.Generate(
            subscription,
            new WecSubscriptionOptions(IssuerCaThumbprints: ["0123456789abcdef0123456789abcdef01234567\n"])));

        Assert.Throws<InvalidOperationException>(() => CloudAgentSettings.FromEnvironment(name => name switch
        {
            "BOWER_COLLECTOR_URL" => "http://127.0.0.1:4319",
            "BOWER_GCP_PUBSUB_SUBSCRIPTION" => "projects/my-security-proj/subscriptions/audit-sub\n",
            _ => null
        }));
    }
}
