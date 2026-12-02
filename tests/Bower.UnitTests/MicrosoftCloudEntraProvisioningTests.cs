using System.Text.Json;
using Bower.Integrity;
using Bower.Packs;
using Bower.Source.MicrosoftCloud;

namespace Bower.UnitTests;

/// <summary>
/// Entra provisioning logs source (#320) and signed microsoft-entra-provisioning pack.
/// Synthetic fixtures only; no live tenant calls.
/// </summary>
public sealed class MicrosoftCloudEntraProvisioningTests
{
    private const string Tenant = "a1b2c3d4-0000-4000-8000-00000000aaaa";
    private static readonly DateTimeOffset Now = new(2026, 11, 22, 10, 0, 0, TimeSpan.Zero);
    private static string PackSource => Path.Combine(AppContext.BaseDirectory, "packs", "microsoft-entra-provisioning");

    [Fact]
    public void Pack_BuildsSignsAndPassesItsSamples()
    {
        using TemporaryDirectory directory = new();
        (string privateKey, string publicKey, _) = DetachedSigner.GenerateKeyPair();
        string archive = PackArchive.Build(PackSource, privateKey, directory.Path);
        LoadedPack pack = PackArchive.Load(archive, [publicKey]);

        IReadOnlyList<PackSampleResult> results = PackTester.Run(pack, PackArchive.TestPrivacyPolicy(pack.PrivacyProfileYaml));

        Assert.Equal("microsoft-entra-provisioning", pack.Manifest.Id);
        Assert.Single(pack.Policies);
        Assert.Single(pack.Parsers);
        Assert.Equal(2, pack.Detections.Count);
        Assert.Null(pack.PrivacyProfileYaml);
        Assert.All(results, result => Assert.True(result.Passed, $"{result.Name}: {string.Join(" ", result.Problems)}"));
    }

    [Fact]
    public async Task EntraProvisioning_PagesRecordsDropsReasonAndModifiedValuesAndDeduplicates()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        MicrosoftCloudSourceTests.FakeGraph graph = new();
        graph.Respond(
            uri => uri.AbsolutePath.EndsWith("/auditLogs/provisioning", StringComparison.Ordinal)
                && !uri.Query.Contains("skiptoken", StringComparison.Ordinal),
            MicrosoftCloudSourceTests.Fixture("entra-provisioning-page1.json", Now));
        graph.Respond(
            uri => uri.Query.Contains("skiptoken=prov-page2", StringComparison.Ordinal),
            MicrosoftCloudSourceTests.Fixture("entra-provisioning-page2.json", Now));

        MicrosoftCloudSourceTests.MemorySink sink = new();
        FileTailSourceTests.MemoryCursors cursors = new();
        FakeClock clock = new(Now);
        MicrosoftCloudHttp http = new(new HttpClient(graph), new MicrosoftCloudSourceTests.FakeTokens(), clock, () => 0.0);
        MicrosoftCloudInputOptions input = new(
            "entra-prov",
            MicrosoftCloudKinds.EntraProvisioning,
            Tenant,
            new MicrosoftCloudRoute("microsoft-entra-provisioning", 0));
        MicrosoftCloudSource source = new(MicrosoftCloudSourceTests.Configuration(input), sink, cursors, http, clock);

        MicrosoftCloudPollResult result = await source.PollOnceAsync("entra-prov", cancellation);

        Assert.False(result.Backpressure);
        Assert.Equal(2, sink.Records.Count);
        Assert.All(sink.Records, record => Assert.DoesNotContain("secret-", record, StringComparison.Ordinal));
        using JsonDocument first = JsonDocument.Parse(sink.Records[0]);
        Assert.Equal("DuplicateTargetEntries", first.RootElement.GetProperty("errorCode").GetString());
        Assert.Equal("nonServiceFailure", first.RootElement.GetProperty("errorCategory").GetString());
        Assert.Equal("Workday", first.RootElement.GetProperty("sourceSystemName").GetString());
        Assert.Equal("Azure Active Directory", first.RootElement.GetProperty("targetSystemName").GetString());
        Assert.False(first.RootElement.TryGetProperty("reason", out _));
        Assert.False(first.RootElement.TryGetProperty("modifiedProperties", out _));

        string filter = Uri.UnescapeDataString(graph.Requests[0].Query);
        Assert.Contains("activityDateTime ge 2026-11-21T10:00:00Z and activityDateTime lt 2026-11-22T09:55:00Z", filter, StringComparison.Ordinal);
        Assert.All(graph.Requests, uri => Assert.Equal("graph.microsoft.com", uri.Host));

        // Overlap re-read produces identical event IDs.
        MicrosoftCloudSourceTests.FakeGraph again = new();
        again.Respond(
            uri => uri.AbsolutePath.EndsWith("/auditLogs/provisioning", StringComparison.Ordinal)
                && !uri.Query.Contains("skiptoken", StringComparison.Ordinal),
            MicrosoftCloudSourceTests.Fixture("entra-provisioning-page1.json", Now));
        again.Respond(
            uri => uri.Query.Contains("skiptoken=prov-page2", StringComparison.Ordinal),
            MicrosoftCloudSourceTests.Fixture("entra-provisioning-page2.json", Now));
        MicrosoftCloudSourceTests.MemorySink secondSink = new();
        MicrosoftCloudHttp secondHttp = new(new HttpClient(again), new MicrosoftCloudSourceTests.FakeTokens(), clock, () => 0.0);
        await new MicrosoftCloudSource(MicrosoftCloudSourceTests.Configuration(input), secondSink, new FileTailSourceTests.MemoryCursors(), secondHttp, clock)
            .PollOnceAsync("entra-prov", cancellation);
        Assert.Equal(
            sink.Records.Select(Id),
            secondSink.Records.Select(Id));
    }

    private static string Id(string record)
    {
        using JsonDocument document = JsonDocument.Parse(record);
        return document.RootElement.GetProperty("id").GetString()!;
    }
}
