using Bower.Management.Api;
using Bower.Pipeline;

namespace Bower.UnitTests;

public sealed class CustomLogParserTests
{
    [Fact]
    public void Generate_JsonLines_InfersSecurityMappingsAndRedactsPreview()
    {
        const string sample =
            """
            {"timestamp":"2026-07-29T10:00:00Z","severity":"warning","user":"alex@example.test","source_ip":"192.0.2.10","action":"login","token":"must-not-appear"}
            {"timestamp":"2026-07-29T10:01:00Z","severity":"error","user":"casey@example.test","source_ip":"198.51.100.4","action":"login"}
            """;

        CustomLogGenerationResult result = CustomLogParser.Generate(sample);

        Assert.Equal(CustomLogFormat.Json, result.Format);
        Assert.Equal(1, result.Confidence);
        Assert.DoesNotContain(
            result.Configuration.Fields,
            field => field.SourceName == "token");
        Assert.Contains(
            result.Configuration.Fields,
            field => field is
            {
                SourceName: "timestamp",
                Type: CustomLogValueType.DateTime,
                OcsfPath: "time",
                AsimField: "TimeGenerated"
            });
        Assert.Contains(
            result.Configuration.Fields,
            field => field is
            {
                SourceName: "source_ip",
                Type: CustomLogValueType.IpAddress,
                OcsfPath: "src_endpoint.ip",
                AsimField: "SrcIpAddr",
                Sensitive: true
            });
        Assert.True(result.Preview.IsValid);
        Assert.Equal("[redacted]", result.Preview.Rows[0].Fields["user"].Value);
        Assert.Equal("[redacted:ip]", result.Preview.Rows[0].Fields["source_ip"].Value);
        Assert.Contains(
            result.Tests,
            test => test.Name == "rejects malformed record" && !test.ShouldParse);
    }

    [Fact]
    public void Generate_Csv_UsesHeaderAndStableColumnCount()
    {
        const string sample =
            """
            timestamp,severity,username,src_ip,action
            2026-07-29T10:00:00Z,INFO,alex,192.0.2.1,read
            2026-07-29T10:01:00Z,ERROR,casey,192.0.2.2,delete
            """;

        CustomLogGenerationResult result = CustomLogParser.Generate(sample);

        Assert.Equal(CustomLogFormat.Csv, result.Format);
        Assert.Equal(",", result.Configuration.Delimiter);
        Assert.Equal(5, result.Schema.Fields.Count);
        Assert.All(result.Schema.Fields, field => Assert.True(field.Required));
    }

    [Fact]
    public void Generate_KeyValue_HandlesQuotedValues()
    {
        const string sample =
            """
            timestamp=2026-07-29T10:00:00Z severity=INFO user="Alex Lee" action=login
            timestamp=2026-07-29T10:01:00Z severity=ERROR user="Casey Li" action=logout
            """;

        CustomLogGenerationResult result = CustomLogParser.Generate(sample);

        Assert.Equal(CustomLogFormat.KeyValue, result.Format);
        Assert.Equal("=", result.Configuration.KeyValueSeparator);
        Assert.Equal("[redacted]", result.Preview.Rows[0].Fields["user"].Value);
    }

    [Fact]
    public void Generate_CommonLog_ProducesSafeRegexConfiguration()
    {
        const string sample =
            """
            192.0.2.1 - alex [29/Jul/2026:10:00:00 +1000] "GET /admin HTTP/1.1" 403 120
            198.51.100.2 - casey [29/Jul/2026:10:00:01 +1000] "POST /login HTTP/1.1" 200 64
            """;

        CustomLogGenerationResult result = CustomLogParser.Generate(sample);

        Assert.Equal(CustomLogFormat.Regex, result.Format);
        Assert.NotNull(result.Configuration.Pattern);
        Assert.Contains(
            result.Configuration.Fields,
            field => field.SourceName == "method" && field.OcsfPath == "activity_name");
        Assert.True(result.Preview.IsValid);
    }

    [Fact]
    public void Preview_RejectsUnsupportedRegexConstruct()
    {
        CustomLogParserConfiguration configuration = new(
            "1.0",
            CustomLogFormat.Regex,
            [new CustomLogField("value", CustomLogValueType.Text, null, null, true)],
            Pattern: "^(?=x)(?<value>.*)$");

        CustomLogPreviewResult preview = CustomLogParser.Preview(configuration, "x");

        Assert.False(preview.IsValid);
        Assert.Contains(
            preview.Issues,
            issue => issue.Contains("non-backtracking", StringComparison.Ordinal));
    }

    [Fact]
    public async Task SampleReader_AllowsOnlyConfiguredRoot()
    {
        string root = Path.Combine(Path.GetTempPath(), $"bower-custom-log-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        try
        {
            string samplePath = Path.Combine(root, "sample.log");
            await File.WriteAllTextAsync(
                samplePath,
                """{"severity":"INFO"}""",
                TestContext.Current.CancellationToken);

            string sample = await CustomLogSampleReader.ReadAsync(
                new CustomLogInput(null, samplePath),
                root,
                TestContext.Current.CancellationToken);

            Assert.Contains("severity", sample, StringComparison.Ordinal);
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                CustomLogSampleReader.ReadAsync(
                    new CustomLogInput(null, Path.Combine(Path.GetTempPath(), "outside.log")),
                    root,
                    TestContext.Current.CancellationToken));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task SampleReader_RejectsAmbiguousInput()
    {
        await Assert.ThrowsAsync<CustomLogInputException>(() =>
            CustomLogSampleReader.ReadAsync(
                new CustomLogInput("sample", "/tmp/sample.log"),
                null,
                TestContext.Current.CancellationToken));
    }

    [Fact]
    public void GenerateAndPreview_IpInferenceAndValidation_RequireStrictIpv4OrIpv6()
    {
        // Numeric fields whose names happen to contain "ip" must infer as WholeNumber, not IpAddress.
        const string numericSample =
            """
            {"skip_count":0,"pipeline_id":42,"receipt_id":404,"source_ip":"192.0.2.10","client_ip":"2001:db8::1","mapped_ip":"::ffff:192.0.2.10"}
            {"skip_count":3,"pipeline_id":99,"receipt_id":500,"source_ip":"198.51.100.4","client_ip":"2001:0db8:0000:0000:0000:0000:0000:0001","mapped_ip":"::ffff:198.51.100.4"}
            """;

        CustomLogGenerationResult generated = CustomLogParser.Generate(numericSample);
        Assert.Contains(generated.Configuration.Fields, field => field.SourceName == "skip_count" && field.Type == CustomLogValueType.WholeNumber);
        Assert.Contains(generated.Configuration.Fields, field => field.SourceName == "pipeline_id" && field.Type == CustomLogValueType.WholeNumber);
        Assert.Contains(generated.Configuration.Fields, field => field.SourceName == "receipt_id" && field.Type == CustomLogValueType.WholeNumber);
        Assert.Contains(generated.Configuration.Fields, field => field.SourceName == "source_ip" && field.Type == CustomLogValueType.IpAddress);
        Assert.Contains(generated.Configuration.Fields, field => field.SourceName == "client_ip" && field.Type == CustomLogValueType.IpAddress);
        Assert.Contains(generated.Configuration.Fields, field => field.SourceName == "mapped_ip" && field.Type == CustomLogValueType.IpAddress);
        Assert.True(generated.Preview.IsValid);

        // Non-canonical IPv4 (bare integers, shorthand, octal, hex), bracketed IPv6, or whitespace must not match IpAddress.
        CustomLogParserConfiguration ipConfig = new(
            "1.0",
            CustomLogFormat.Json,
            [new CustomLogField("source_ip", CustomLogValueType.IpAddress, "src_endpoint.ip", "SrcIpAddr", true)]);

        foreach (string invalidIp in new[]
        {
            "42",
            "3232235777",
            "10.1",
            "192.168.1",
            "010.0.0.1",
            "0x7f.0.0.1",
            "[::1]",
            "fe80::1%eth0",
            " 192.0.2.10 ",
            "::ffff:010.0.0.1"
        })
        {
            CustomLogPreviewResult preview = CustomLogParser.Preview(ipConfig, $$"""{"source_ip":"{{invalidIp}}"}""");
            Assert.False(preview.IsValid, $"Expected '{invalidIp}' to fail IpAddress validation.");
        }

        // Valid IPv4 and IPv6 addresses pass Preview validation.
        foreach (string validIp in new[] { "192.0.2.10", "2001:db8::1", "::ffff:192.0.2.10" })
        {
            CustomLogPreviewResult preview = CustomLogParser.Preview(ipConfig, $$"""{"source_ip":"{{validIp}}"}""");
            Assert.True(preview.IsValid, $"Expected '{validIp}' to pass IpAddress validation.");
        }
    }
}
