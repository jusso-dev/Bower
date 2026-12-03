using System.Globalization;
using System.Text;
using Bower.Abstractions;
using Bower.Collector;
using Bower.Dcr;
using Bower.Output.AmaSyslog;
using Bower.Output.S3;
using Bower.Redaction.Privacy;
using Bower.UnitTests.PropertyTesting;
using Xunit;

namespace Bower.UnitTests.Properties;

/// <summary>
/// Property-based tests mined from collector settings, health record, and output bug fixes:
/// 2a0c921 (32-bit wrap refusal), 95beaf8 (Key Vault ref refusal), 4558a1b / db6dd67 / e5ac34f
/// (AMA syslog facility bijection &amp; byte cap), 33a0130 / 63c5139 / f2c7df0 (health record budget
/// &amp; zero-redaction), 88bf0ca (S3 key injectivity).
/// </summary>
public sealed class CollectorSettingsHealthAndOutputPropertyTests
{
    [Fact]
    public void CollectorSettings_Refuses32BitWrappingIntegersAcrossAllInt32Settings()
    {
        string[] settings =
        [
            "BOWER_INGEST_RATE_PER_SECOND",
            "BOWER_MAX_DELIVERY_ATTEMPTS",
            "BOWER_AMA_SYSLOG_MAX_BYTES",
            "BOWER_TAP_MAX_SESSIONS",
            "BOWER_TAP_MAX_EVENTS_PER_SECOND"
        ];

        Gen<(string Key, long Value)> gen = Gen.Zip(
            Gen.Elements(settings),
            BowerGenerators.WrappingInt64(1, 500));

        Property.ForAll(
            gen,
            sample =>
            {
                Dictionary<string, string?> env = new(StringComparer.Ordinal)
                {
                    [sample.Key] = sample.Value.ToString(CultureInfo.InvariantCulture)
                };
                Assert.ThrowsAny<Exception>(() => CollectorSettings.FromEnvironment(k => env.GetValueOrDefault(k)));
            },
            iterations: 120);
    }

    [Fact]
    public void CollectorSettings_RejectsKeyVaultAndAppConfigReferencesWithoutEchoingToken()
    {
        Gen<string> prefix = Gen.Elements(
            "@Microsoft.KeyVault(",
            "@MICROSOFT.KEYVAULT(",
            "@microsoft.appconfiguration(",
            "prefix-@Microsoft.KeyVault(SecretUri=https://vault/secrets/tok)");
        Gen<string> secretTail = Gen.StringOf("abcdefghijklmnopqrstuvwxyz0123456789", 10, 20);

        Property.ForAll(
            Gen.Zip(prefix, secretTail),
            sample =>
            {
                string badToken = sample.Item1 + sample.Item2 + ")";
                Dictionary<string, string?> env = new(StringComparer.Ordinal)
                {
                    ["BOWER_INGEST_TOKEN"] = badToken
                };
                Exception ex = Assert.ThrowsAny<Exception>(() => CollectorSettings.FromEnvironment(k => env.GetValueOrDefault(k)));
                Assert.DoesNotContain(sample.Item2, ex.Message);
            },
            iterations: 100);
    }

    [Fact]
    public void AmaSyslogFacility_BijectiveForLocal0ToLocal7AndRefusesAllOthers()
    {
        Property.ForAll(
            Gen.Int(-20, 40),
            number =>
            {
                bool ok = AmaSyslogOutputOptions.TryParseFacility(number.ToString(CultureInfo.InvariantCulture), out int parsed);
                if (number is >= 16 and <= 23)
                {
                    Assert.True(ok);
                    Assert.Equal(number, parsed);
                    string name = $"local{number - 16}";
                    Assert.True(AmaSyslogOutputOptions.TryParseFacility(name, out int byName));
                    Assert.Equal(number, byName);
                }
                else
                {
                    Assert.False(ok);
                }
            },
            iterations: 120);
    }

    [Fact]
    public void S3ObjectLayout_KeysAreDeterministicAndInjectiveAcrossDistinctCollectorOrPayload()
    {
        DateTimeOffset ts = new(2026, 10, 15, 14, 0, 0, TimeSpan.Zero);
        Gen<(string CollectorA, string CollectorB, string BodyA, string BodyB)> gen = new(
            r => (
                "col-" + r.NextInt(1, 50),
                "col-" + r.NextInt(51, 100),
                "{\"a\":" + r.NextInt(1, 1000) + "}\n",
                "{\"a\":" + r.NextInt(1001, 2000) + "}\n"),
            static _ => []);

        Property.ForAll(
            gen,
            sample =>
            {
                byte[] bytesA = Encoding.UTF8.GetBytes(sample.BodyA);
                byte[] bytesB = Encoding.UTF8.GetBytes(sample.BodyB);
                string key1 = S3ObjectLayout.Key("bower", sample.CollectorA, ts, ["e1"], bytesA, gzip: true);
                string key1Repeat = S3ObjectLayout.Key("bower", sample.CollectorA, ts, ["e1"], bytesA, gzip: true);
                string keyDiffCollector = S3ObjectLayout.Key("bower", sample.CollectorB, ts, ["e1"], bytesA, gzip: true);
                string keyDiffBody = S3ObjectLayout.Key("bower", sample.CollectorA, ts, ["e1"], bytesB, gzip: true);
                string keyDiffId = S3ObjectLayout.Key("bower", sample.CollectorA, ts, ["e2"], bytesA, gzip: true);

                Assert.Equal(key1, key1Repeat);
                Assert.NotEqual(key1, keyDiffCollector);
                Assert.NotEqual(key1, keyDiffBody);
                Assert.NotEqual(key1, keyDiffId);
            },
            iterations: 150);
    }

    [Fact]
    public void SentinelSchema_SyslogTransformKql_CoversEveryDefaultColumnAndAnchorsBase64()
    {
        string kql = SentinelSchema.Default.SyslogTransformKql("bower-b64:", "bower");
        Assert.Contains("ProcessName == \"bower\"", kql);
        Assert.Contains("^\\s*bower-b64:", kql);
        foreach (TableColumn column in SentinelSchema.Default.TableColumns)
        {
            Assert.Contains(column.Name, kql);
        }
    }
}
