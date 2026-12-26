using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Bower.Abstractions;
using Bower.Core;

namespace Bower.UnitTests;

public sealed class CoreAndAbstractionsHardeningTests
{
    [Fact]
    public void HttpGuardHelpers_ReadRetryAfter_ClampsHugeDeltaWithoutOverflow()
    {
        DateTimeOffset nearMax = new(9999, 12, 31, 23, 50, 0, TimeSpan.Zero);
        TimeSpan maxDelay = TimeSpan.FromMinutes(5);

        // Max valid RetryConditionHeaderValue delta (int.MaxValue seconds) near DateTimeOffset.MaxValue
        // previously threw ArgumentOutOfRangeException from now.Add(delta).
        RetryConditionHeaderValue huge = new(TimeSpan.FromSeconds(int.MaxValue));
        DateTimeOffset? clamped = HttpGuardHelpers.ReadRetryAfter(huge, nearMax, maxDelay);
        Assert.Equal(nearMax.Add(maxDelay), clamped);

        DateTimeOffset now = new(2026, 12, 26, 12, 0, 0, TimeSpan.Zero);
        Assert.Null(HttpGuardHelpers.ReadRetryAfter(new RetryConditionHeaderValue(TimeSpan.Zero), now, maxDelay));
        Assert.Null(HttpGuardHelpers.ReadRetryAfter(new RetryConditionHeaderValue(now.AddSeconds(-5)), now, maxDelay));
        Assert.Equal(now.AddSeconds(30), HttpGuardHelpers.ReadRetryAfter(new RetryConditionHeaderValue(TimeSpan.FromSeconds(30)), now, maxDelay));
        Assert.Throws<ArgumentOutOfRangeException>(() => HttpGuardHelpers.ReadRetryAfter(huge, now, TimeSpan.FromSeconds(-1)));
    }

    [Fact]
    public async Task HttpGuardHelpers_ReadBoundedAndReadCaBundle_ValidateArgumentsAndBounds()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using MemoryStream stream = new([1, 2, 3]);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => HttpGuardHelpers.ReadBoundedAsync(stream, -1, cancellation));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => HttpGuardHelpers.ReadBoundedAsync(stream, 10, cancellation, bufferSize: 0));

        using TemporaryDirectory directory = new();
        string hugeBundle = Path.Combine(directory.Path, "huge-ca.pem");
        File.WriteAllBytes(hugeBundle, new byte[1_100_000]);
        InvalidOperationException hugeError = Assert.Throws<InvalidOperationException>(
            () => HttpGuardHelpers.ReadCaBundle(hugeBundle, "TEST_CA_BUNDLE"));
        Assert.Contains("TEST_CA_BUNDLE", hugeError.Message, StringComparison.Ordinal);

        // Non-self-signed intermediate must be rejected when requireSelfSignedRoots is true.
        using RSA rootKey = RSA.Create(2048);
        CertificateRequest rootReq = new("CN=Root CA", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 rootCert = rootReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        using RSA interKey = RSA.Create(2048);
        CertificateRequest interReq = new("CN=Intermediate CA", interKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        interReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 interCert = interReq.Create(rootCert, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(15), [1, 2, 3, 4]);

        string interPath = Path.Combine(directory.Path, "intermediate.pem");
        File.WriteAllText(interPath, interCert.ExportCertificatePem());
        InvalidOperationException interError = Assert.Throws<InvalidOperationException>(
            () => HttpGuardHelpers.ReadCaBundle(interPath, "TEST_ROOT_CA", requireSelfSignedRoots: true));
        Assert.Contains("self-signed root CA", interError.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void EventTap_ValidatesOptionsAtConstruction()
    {
        FakeClock clock = new(TestEvents.Now);
        Assert.Throws<ArgumentOutOfRangeException>(() => new EventTap(new EventTapOptions { MaximumSessions = -1 }, clock));
        Assert.Throws<ArgumentOutOfRangeException>(() => new EventTap(new EventTapOptions { MaximumEventsPerSecond = 0 }, clock));
        Assert.Throws<ArgumentOutOfRangeException>(() => new EventTap(new EventTapOptions { MaximumEvents = 0 }, clock));
        Assert.Throws<ArgumentOutOfRangeException>(() => new EventTap(new EventTapOptions { MaximumEventBytes = -1 }, clock));
        Assert.Throws<ArgumentOutOfRangeException>(() => new EventTap(new EventTapOptions { MaximumDuration = TimeSpan.Zero }, clock));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(70000)]
    public void ProducerAuthorization_RejectsOutOfRangeConfigPortsAndOversizedFiles(int badPort)
    {
        string json = $$"""
            [
              {
                "producer": "svc-1",
                "application": { "name": "portal", "environment": "prod" },
                "source": { "port": {{badPort}} }
              }
            ]
            """;
        Assert.Throws<FormatException>(() => ProducerAuthorization.FromJson(json));

        using TemporaryDirectory directory = new();
        string bigScopes = Path.Combine(directory.Path, "scopes.json");
        File.WriteAllBytes(bigScopes, new byte[ProducerAuthorization.MaximumScopesBytes + 1024]);
        Assert.Throws<FormatException>(() => new ProducerAuthorization(bigScopes));
    }

    [Fact]
    public void SourceExpectationsLoader_RejectsOversizedFileDuringStreamingRead()
    {
        using TemporaryDirectory directory = new();
        string bigExpectations = Path.Combine(directory.Path, "expectations.json");
        File.WriteAllBytes(bigExpectations, new byte[300 * 1024]);

        Assert.Throws<InvalidDataException>(() => SourceExpectationsLoader.LoadFile(bigExpectations));
        Assert.Throws<InvalidDataException>(() => SourceExpectationsLoader.Parse(new string(' ', 300 * 1024)));

        string bomExpectations = "\uFEFF" + """
            {
              "apiVersion": "bower.security/v1",
              "kind": "SourceExpectations",
              "sources": [
                { "application": "payroll", "environment": "production", "maximumSilenceMinutes": 30 }
              ]
            }
            """;
        Assert.Single(SourceExpectationsLoader.Parse(bomExpectations).Sources);

        string controlExpectations = """
            {
              "apiVersion": "bower.security/v1",
              "kind": "SourceExpectations",
              "sources": [
                { "application": "pay\u0000roll", "environment": "production", "maximumSilenceMinutes": 30 }
              ]
            }
            """;
        Assert.Throws<InvalidDataException>(() => SourceExpectationsLoader.Parse(controlExpectations));
    }

    [Fact]
    public void ProducerAuthorization_RejectsControlCharactersInProducerId()
    {
        string controlProducer = """
            [
              {
                "producer": "svc\u00001",
                "application": { "name": "portal", "environment": "prod" }
              }
            ]
            """;
        Assert.Throws<FormatException>(() => ProducerAuthorization.FromJson(controlProducer));
    }

    [Fact]
    public void PipelineTelemetry_IgnoresUnknownSourcesInMarkChangedAndValidatesBusiestMaximum()
    {
        FakeClock clock = new(TestEvents.Now);
        PipelineTelemetry telemetry = new(clock);
        telemetry.MarkChanged([new SourceActivity("unknown-app", "prod", TestEvents.Now, 1)]);

        Assert.Empty(telemetry.TakeChangedSources());
        Assert.Throws<ArgumentOutOfRangeException>(() => telemetry.BusiestSources(-1));
    }
}
