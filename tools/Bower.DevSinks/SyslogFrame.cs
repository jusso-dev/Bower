using System.Buffers.Text;
using System.Text;

namespace Bower.DevSinks;

/// <summary>
/// Decodes the frame <c>Bower.Output.AmaSyslog</c> writes:
/// <c>&lt;PRI&gt;Mmm dd hh:mm:ss bower: bower-b64:&lt;base64 envelope&gt;</c>.
/// </summary>
public static class SyslogFrame
{
    public const string MessagePrefix = "bower-b64:";
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>The decoded envelope JSON, or null when the datagram is not a Bower frame.</summary>
    public static string? DecodeEnvelope(ReadOnlySpan<byte> datagram)
    {
        int start = datagram.IndexOf("bower-b64:"u8);
        if (start < 0 || datagram.Length == 0 || datagram[0] != (byte)'<')
        {
            return null;
        }

        ReadOnlySpan<byte> encoded = datagram[(start + MessagePrefix.Length)..].TrimEnd("\r\n\0"u8);
        if (encoded.IsEmpty)
        {
            return null;
        }

        int maxDecoded = Base64.GetMaxDecodedFromUtf8Length(encoded.Length);
        if (maxDecoded > DevSinkStore.MaximumRecordBytes + 3)
        {
            return null;
        }

        byte[] json = new byte[maxDecoded];
        if (Base64.DecodeFromUtf8(encoded, json, out _, out int written) != System.Buffers.OperationStatus.Done
            || written > DevSinkStore.MaximumRecordBytes)
        {
            return null;
        }

        try
        {
            return StrictUtf8.GetString(json, 0, written);
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
    }
}
