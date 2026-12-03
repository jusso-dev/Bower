using System.Text.Json;
using Bower.Redaction;
using Bower.Redaction.Detectors;
using Bower.Redaction.Privacy;
using Bower.Redaction.Validation;
using Bower.UnitTests.PropertyTesting;
using Xunit;

namespace Bower.UnitTests.Properties;

/// <summary>
/// Property-based tests mined from redaction bug fixes:
/// 01e0010 (UUID/32-hex immunity), 52a1351 (surrogate safety, unique renamed keys, DigitsOnly),
/// 7b26f4f (number/key scanning, HMAC key enforcement, fail-closed), 81ce822 / 749a95e (determinism,
/// precedence, non-overlapping spans, complexity/timeout bounds).
/// </summary>
public sealed class RedactionPropertyTests
{
    [Fact]
    public void StructuredNumberDetectors_NeverMatchWhollyInsideCanonicalUuidsOr32Hex_WhileAdjacentPiiRedacts()
    {
        PrivacyEngine engine = new();
        Gen<(string Uuid, string Tfn)> gen = Gen.Zip(BowerGenerators.ChecksumValidUuid(), BowerGenerators.ValidTfn());

        Property.ForAll(
            gen,
            (sample, coverage) =>
            {
                string uuidOnly = JsonSerializer.Serialize(new { eventId = sample.Uuid, correlation = sample.Uuid });
                PrivacyScanResult clean = engine.RedactJson(uuidOnly);
                Assert.True(clean.Succeeded);
                Assert.DoesNotContain(clean.Findings, f => CanonicalIdentifierTokens.StructuredNumberDetectorIds.Contains(f.DetectorId));
                Assert.Contains(sample.Uuid, clean.RedactedJson);
                coverage.Hit("uuid-preserved");

                string adjacent = JsonSerializer.Serialize(new { eventId = sample.Uuid, note = $"{sample.Uuid} tfn={sample.Tfn}" });
                PrivacyScanResult mixed = engine.RedactJson(adjacent);
                Assert.True(mixed.Succeeded);
                Assert.Contains(mixed.Findings, f => f.DetectorId == DetectorIds.Tfn);
                Assert.DoesNotContain(sample.Tfn, mixed.RedactedJson);
                Assert.Contains(sample.Uuid, mixed.RedactedJson);
                coverage.Hit("adjacent-tfn-redacted");
            },
            iterations: 150,
            verifyCoverage: c =>
            {
                c.RequireAtLeast("uuid-preserved", 100);
                c.RequireAtLeast("adjacent-tfn-redacted", 100);
            });
    }

    [Fact]
    public void Masking_NeverSplitsSurrogatePairsAcrossHostileUtf16Strings()
    {
        PrivacyPolicy policy = PrivacyPolicy.CreateDefault();
        PolicyApplicator applicator = new(policy);

        Property.ForAll(
            BowerGenerators.HostileString(0, 40),
            text =>
            {
                string masked = applicator.ApplyToValue(text, PrivacyAction.Mask) ?? string.Empty;
                // Count well-formed surrogate pairs: no newly introduced lone surrogate can appear
                // from splitting a valid pair at keepPrefix / keepSuffix boundaries.
                for (int i = 0; i < masked.Length; i++)
                {
                    if (char.IsHighSurrogate(masked[i]) && i + 1 < masked.Length && masked[i + 1] == '*')
                    {
                        // Only legal if the input itself had that exact lone high surrogate before non-low.
                        int idx = text.IndexOf(masked[i]);
                        Assert.True(idx >= 0 && (idx + 1 == text.Length || !char.IsLowSurrogate(text[idx + 1])),
                            $"Mask split a valid high surrogate at index {i}.");
                    }
                }
            },
            iterations: 300);
    }

    [Fact]
    public void RedactJson_IsDeterministicAndNeverLeaksEmbeddedSecretsOrSensitiveUrls()
    {
        PrivacyEngine engine = new();
        Gen<(string Pan, string Tfn, string QueryVal)> gen = Gen.Zip(
            BowerGenerators.ValidVisaPan(),
            BowerGenerators.ValidTfn(),
            Gen.StringOf("abcdefghijklmnopqrstuvwxyz0123456789", 8, 20));

        Property.ForAll(
            gen,
            sample =>
            {
                string json = JsonSerializer.Serialize(new
                {
                    eventId = "evt-det",
                    pan = sample.Pan,
                    tfn = sample.Tfn,
                    url = new[] { $"/callback?code={sample.QueryVal}#frag" },
                    password = $"pw-{sample.QueryVal}"
                });

                PrivacyScanResult r1 = engine.RedactJson(json);
                PrivacyScanResult r2 = engine.RedactJson(json);

                Assert.True(r1.Succeeded);
                Assert.True(r2.Succeeded);
                Assert.Equal(r1.RedactedJson, r2.RedactedJson);
                Assert.DoesNotContain(sample.Pan, r1.RedactedJson);
                Assert.DoesNotContain(sample.Tfn, r1.RedactedJson);
                Assert.DoesNotContain(sample.QueryVal, r1.RedactedJson);
            },
            iterations: 150);
    }

    [Fact]
    public void ChecksumAlgorithms_DigitsOnly_PreservesExactAsciiDigitsAcrossArbitrarySeparators()
    {
        Gen<string> gen = Gen.StringOf("0123456789 -./_abcXYZ\t\n", 0, 500);

        Property.ForAll(
            gen,
            input =>
            {
                string actual = ChecksumAlgorithms.DigitsOnly(input);
                string expected = new(input.Where(c => c is >= '0' and <= '9').ToArray());
                Assert.Equal(expected, actual);
            },
            iterations: 250);
    }

    [Fact]
    public void CustomPatternTranslator_ValidPatternsAlwaysHavePositiveComplexityWithinCap()
    {
        Gen<string> atoms = Gen.Elements("a", "b", "[0-9]", "[a-z]", "(?:ab|cd)", "\\d");
        Gen<string> quants = Gen.Elements("", "?", "+", "*", "{1,3}", "{2}");
        Gen<string> patternGen = new(
            r =>
            {
                int parts = r.NextInt(1, 5);
                return string.Concat(Enumerable.Range(0, parts).Select(_ => atoms.Generate(r) + quants.Generate(r)));
            },
            static _ => []);

        Property.ForAll(
            patternGen,
            pattern =>
            {
                CustomPatternTranslation translated = CustomPatternTranslator.Translate(pattern, ignoreCase: false);
                Assert.True(translated.Complexity >= 1);
                if (translated.Complexity <= CustomPatternTranslator.MaximumComplexity && !translated.MatchesEmpty)
                {
                    CustomDetectorDefinition def = CustomDetectorDefinition.Create(
                        "custom.prop",
                        pattern,
                        PrivacyAction.Replace,
                        ignoreCase: false,
                        wholeWord: false,
                        description: "generated");
                    Assert.Equal("custom.prop", def.Id);
                }
            },
            iterations: 200);
    }
}
