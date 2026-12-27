using Bower.Redaction;
using Bower.Redaction.Privacy;

namespace Bower.UnitTests;

public sealed class RedactionSurrogateHardeningTests
{
    private static readonly string HighSurrogate = ((char)0xD800).ToString();
    private static readonly string LowSurrogate = ((char)0xDC00).ToString();

    [Fact]
    public void KeyedFieldHasherAndPrivacyPolicy_RejectUnpairedSurrogates()
    {
        KeyedFieldHasher hasher = new(new byte[32]);
        Assert.Throws<ArgumentException>(() => hasher.Hash("value", $"k-{HighSurrogate}"));
        Assert.Throws<ArgumentException>(() => hasher.Hash("value", $"k-{LowSurrogate}"));

        PrivacyPolicy badKeyId = new() { HmacKeyId = $"k-{HighSurrogate}" };
        Assert.Throws<ArgumentException>(() => badKeyId.Validate());

        PrivacyPolicy badReplacement = new() { ReplacementText = $"[REDACTED-{LowSurrogate}]" };
        Assert.Throws<ArgumentException>(() => badReplacement.Validate());
    }
}
