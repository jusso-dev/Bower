using System.Text;
using Bower.Source.Docker;
using Bower.Source.Syslog;
using Bower.Source.WindowsEventLog;
using Bower.UnitTests.PropertyTesting;
using Xunit;

namespace Bower.UnitTests.Properties;

/// <summary>
/// Property-based tests mined from syslog, Docker, and Windows Event Log bug fixes:
/// df0805a (stream chunking invariance), 56d503d (RFC 5424/3164 strictness &amp; NYE wrap),
/// e001fc9 (Docker NonBacktracking determinism), 024b623 / 45291ec (Windows XML hostile chars
/// &amp; reversible unpaired surrogates).
/// </summary>
public sealed class SyslogAndSourceMappersPropertyTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task SyslogFrameReader_ArbitraryStreamChunkingPreservesExactFrameSequence()
    {
        Gen<(IReadOnlyList<string> Messages, ulong ChunkSeed)> gen = Gen.Zip(
            Gen.ListOf(Gen.StringOf("abcdefghijklmnopqrstuvwxyz0123456789 :-_[]", 5, 80), 1, 8),
            new Gen<ulong>(r => r.NextUInt64(), static _ => []));

        await Property.ForAllAsync(
            gen,
            async sample =>
            {
                StringBuilder wire = new();
                List<string> expected = [];
                foreach (string msg in sample.Messages)
                {
                    string frame = $"<34>1 2026-10-15T12:00:00Z host app - - - {msg}";
                    expected.Add(frame);
                    wire.Append(Encoding.UTF8.GetByteCount(frame)).Append(' ').Append(frame).Append("\r\n");
                }

                byte[] bytes = Encoding.UTF8.GetBytes(wire.ToString());
                List<byte[]> chunks = BowerGenerators.PartitionBytes(new PropertyRandom(sample.ChunkSeed), bytes, maxChunk: 19);

                await using ChunkedReadStream stream = new(chunks);
                SyslogFrameReader reader = new(stream, 4_096);
                List<string> actual = [];
                while (true)
                {
                    SyslogFrameResult res = await reader.ReadFrameAsync(Cancellation);
                    if (res.IsEnd)
                    {
                        break;
                    }

                    Assert.Null(res.Failure);
                    actual.Add(Encoding.UTF8.GetString(res.Frame.Span));
                }

                Assert.Equal(expected, actual);
            },
            iterations: 120);
    }

    [Fact]
    public void SyslogParser_NeverThrowsUnhandledOnArbitraryBytes()
    {
        DateTimeOffset now = new(2026, 10, 15, 12, 0, 0, TimeSpan.Zero);

        Property.ForAll(
            Gen.Bytes(0, 128),
            frame =>
            {
                bool ok = SyslogParser.TryParse(frame, now, out SyslogMessage? message, out string? failure);
                Assert.True(ok ? message is not null && failure is null : failure is not null);
            },
            iterations: 300);
    }

    [Fact]
    public void WindowsEventXml_EscapeUnpairedSurrogates_IsInjectiveAcrossHostileStrings()
    {
        Gen<(string A, string B)> gen = Gen.Zip(
            BowerGenerators.HostileString(1, 24),
            BowerGenerators.HostileString(1, 24));

        Property.ForAll(
            gen,
            pair =>
            {
                string escA = WindowsEventXml.EscapeUnpairedSurrogates(pair.A);
                string escB = WindowsEventXml.EscapeUnpairedSurrogates(pair.B);
                if (string.Equals(pair.A, pair.B, StringComparison.Ordinal))
                {
                    Assert.Equal(escA, escB);
                }
                else
                {
                    Assert.NotEqual(escA, escB);
                }
            },
            iterations: 300);
    }

    [Fact]
    public void WindowsEventXml_EscapeForbiddenCharacters_AllowsParsingControlCharsAndLoneSurrogates()
    {
        DateTimeOffset now = new(2026, 10, 15, 12, 0, 0, TimeSpan.Zero);

        Property.ForAll(
            BowerGenerators.HostileString(1, 30),
            raw =>
            {
                // Escape XML markup delimiters so we test forbidden control/surrogate chars specifically.
                string content = raw.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;");
                string xml =
                    $"""
                    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                      <System>
                        <Provider Name="Microsoft-Windows-Security-Auditing"/>
                        <EventID>4625</EventID>
                        <TimeCreated SystemTime="2026-10-15T12:00:00Z"/>
                        <EventRecordID>100</EventRecordID>
                        <Channel>Security</Channel>
                        <Computer>host01</Computer>
                      </System>
                      <EventData>
                        <Data Name="TargetUserName">{content}</Data>
                      </EventData>
                    </Event>
                    """;

                WindowsEvent parsed = WindowsEventXml.Parse(xml);
                Assert.Equal(4625, parsed.EventId);
                Assert.Single(parsed.Data);
            },
            iterations: 200);
    }

    [Fact]
    public void DockerLogEventMapper_IsDeterministicAcrossHostileLines()
    {
        DockerContainer container = new("cid-1", "web", "nginx:latest", "/tmp/c.log", new Dictionary<string, string>());

        DockerLogEventMapper mapper = new(new DockerMapperOptions { SidecarId = "sidecar-pbt" });

        Property.ForAll(
            BowerGenerators.HostileString(0, 120),
            line =>
            {
                DockerLogRecord rec = new(line, "stderr", TestEvents.Now, "fp", 0, Math.Max(1, line.Length), null);
                DockerMappedEvent first = mapper.Map(container, rec, TestEvents.Now);
                DockerMappedEvent second = mapper.Map(container, rec, TestEvents.Now);
                Assert.Equal(first, second);
            },
            iterations: 250);
    }

    private sealed class ChunkedReadStream(IReadOnlyList<byte[]> chunks) : Stream
    {
        private int chunkIndex;
        private int chunkOffset;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count) =>
            Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            while (chunkIndex < chunks.Count && chunkOffset >= chunks[chunkIndex].Length)
            {
                chunkIndex++;
                chunkOffset = 0;
            }

            if (chunkIndex >= chunks.Count)
            {
                return 0;
            }

            ReadOnlySpan<byte> src = chunks[chunkIndex].AsSpan(chunkOffset);
            int take = Math.Min(src.Length, buffer.Length);
            src[..take].CopyTo(buffer);
            chunkOffset += take;
            return take;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Read(buffer.Span));
    }
}
