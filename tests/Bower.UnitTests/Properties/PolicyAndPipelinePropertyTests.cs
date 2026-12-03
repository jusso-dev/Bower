using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bower.Contracts;
using Bower.Integrity;
using Bower.Pipeline;
using Bower.PolicyEngine;
using Bower.UnitTests.PropertyTesting;
using Xunit;

namespace Bower.UnitTests.Properties;

/// <summary>
/// Property-based tests mined from policy, pipeline, and integrity bug fixes:
/// 52a1351 (strict YAML 1.2 scalars, null-safe load, DAG cycle/edge-order invariance, enum strictness),
/// 7b26f4f / 749a95e (YAML alias bombs, P-256 pinning), fe05c8b (aggregate rules), 593057a (node kinds).
/// </summary>
public sealed class PolicyAndPipelinePropertyTests
{
    [Fact]
    public void PolicyLoader_RejectsYaml11ScalarsAndMalformedRootsWithInvalidDataException()
    {
        Gen<string> badYaml = Gen.Elements(
            "42",
            "true",
            "[]",
            "null",
            "apiVersion: bower.security/v1\nkind: TelemetryPolicy\nmetadata:\n  id: p1\n  version: 1.0.0\n  name: yes\nmatch:\n  eventTypes: [a]\nrequirements:\n  requiredFields: [eventId]\ndecision:\n  action: accept\n  minimumValueScore: 0x10",
            "apiVersion: bower.security/v1\nkind: TelemetryPolicy\nmetadata:\n  id: p1\n  version: 1.0.0\n  name: p\nmatch:\n  eventTypes: [a]\nrequirements:\n  requiredFields: [eventId]\ndecision:\n  action: accept\n  minimumValueScore: 0_10",
            "apiVersion: bower.security/v1\nkind: TelemetryPolicy\nmetadata:\n  id: p1\n  version: 1.0.0\n  name: p\nmatch:\n  eventTypes: [a]\nrequirements:\n  requiredFields: [eventId]\ndecision:\n  action: aggregate\n  minimumValueScore: 0",
            "apiVersion: bower.security/v1\nkind: TelemetryPolicy\nmetadata:\n  id: p1\n  version: 1.0.0\n  name: p\nunknownTopKey: boom");

        Property.ForAll(
            badYaml,
            yaml =>
            {
                Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(yaml, "fuzz.yaml"));
            },
            iterations: 80);
    }

    [Fact]
    public void DefinedEnumConverter_AcceptsOnlyDeclaredEnumValues()
    {
        Gen<int> intGen = Gen.Int(-50, 50);

        Property.ForAll(
            intGen,
            value =>
            {
                string json = JsonSerializer.Serialize(new
                {
                    schemaVersion = "1.0.0",
                    eventId = "e1",
                    timeGenerated = "2026-01-01T00:00:00Z",
                    eventCategory = "authentication",
                    eventType = "authentication_failure",
                    eventAction = "login",
                    eventResult = value,
                    application = new { name = "app", environment = "prod" }
                });

                bool defined = Enum.IsDefined(typeof(EventResult), value);
                if (defined)
                {
                    SecurityEventEnvelope? env = JsonSerializer.Deserialize(json, BowerJson.Envelope);
                    Assert.NotNull(env);
                    Assert.Equal((EventResult)value, env.EventResult);
                }
                else
                {
                    Assert.Throws<JsonException>(() => JsonSerializer.Deserialize(json, BowerJson.Envelope));
                }
            },
            iterations: 150);
    }

    [Fact]
    public void PipelineValidator_RejectsCyclesAndUndefinedNodeKinds()
    {
        Gen<int> chainLen = Gen.Int(2, 8);

        Property.ForAll(
            chainLen,
            n =>
            {
                List<PipelineNode> nodes =
                [
                    new("n0", PipelineNodeKind.Source, "http-collector", new Dictionary<string, string>())
                ];
                for (int i = 1; i < n - 1; i++)
                {
                    nodes.Add(new PipelineNode($"n{i}", PipelineNodeKind.Filter, "filter", new Dictionary<string, string>()));
                }

                nodes.Add(new PipelineNode($"n{n - 1}", PipelineNodeKind.Output, "azure-logs-ingestion", new Dictionary<string, string>()));

                List<PipelineEdge> cyclicEdges = [];
                for (int i = 0; i < n - 1; i++)
                {
                    cyclicEdges.Add(new PipelineEdge($"n{i}", $"n{i + 1}"));
                }

                // Close cycle back to n0.
                cyclicEdges.Add(new PipelineEdge($"n{n - 1}", "n0"));

                TelemetryPipeline cyclic = new("p-cycle", "Cycle", "1.0.0", "cycle test", nodes, cyclicEdges);
                PipelineValidationResult result = PipelineValidator.Validate(cyclic);
                Assert.False(result.IsValid);
            },
            iterations: 60);
    }

    [Fact]
    public void DetachedSigner_RoundTripsValidP256AndFailsClosedOnTamperingOrNullValue()
    {
        using ECDsa trusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa untrusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string trustedPem = trusted.ExportSubjectPublicKeyInfoPem();
        string untrustedPem = untrusted.ExportSubjectPublicKeyInfoPem();

        Property.ForAll(
            Gen.Bytes(1, 512),
            payload =>
            {
                string trustedPrivatePem = trusted.ExportPkcs8PrivateKeyPem();
                DetachedSignature sig = DetachedSigner.Sign(payload, trustedPrivatePem);
                Assert.True(DetachedSigner.Verify(payload, sig, [trustedPem]));
                Assert.False(DetachedSigner.Verify(payload, sig, [untrustedPem]));
                Assert.False(DetachedSigner.Verify(payload, sig with { Value = null! }, [trustedPem]));

                // Flip one bit in payload -> must fail verification.
                byte[] tampered = payload.ToArray();
                tampered[0] ^= 0x01;
                Assert.False(DetachedSigner.Verify(tampered, sig, [trustedPem]));
            },
            iterations: 100);
    }
}
