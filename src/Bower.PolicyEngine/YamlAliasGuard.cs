using System.Text;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;

namespace Bower.YamlShared;

/// <summary>
/// Bounds YAML anchor/alias expansion before deserialisation so small inputs cannot
/// amplify into gigabytes of expanded strings or sequences (billion-laughs / alias bomb).
/// Shared by policy and privacy-profile YAML loaders via linked compilation.
/// </summary>
internal static class YamlAliasGuard
{
    private const int MaximumNestingDepth = 64;

    public static void RequireBoundedAliases(
        string yaml,
        int maximumAliases,
        long maximumExpandedBytes,
        int maximumExpandedEvents)
    {
        Parser parser = new(new StringReader(yaml));
        Dictionary<string, (long Bytes, long Events)> anchors = new(StringComparer.Ordinal);
        Stack<AnchorFrame> frames = new();
        int aliases = 0;
        long totalEvents = 0;
        long totalBytes = 0;

        while (parser.MoveNext())
        {
            ParsingEvent current = parser.Current!;
            switch (current)
            {
                case MappingStart map:
                    frames.Push(new AnchorFrame(map.Anchor.IsEmpty ? null : map.Anchor.Value, 0, 1));
                    if (frames.Count > MaximumNestingDepth)
                    {
                        throw new YamlException(map.Start, map.End, "YAML nesting depth exceeds allowed bounds.");
                    }

                    totalEvents++;
                    break;
                case SequenceStart seq:
                    frames.Push(new AnchorFrame(seq.Anchor.IsEmpty ? null : seq.Anchor.Value, 0, 1));
                    if (frames.Count > MaximumNestingDepth)
                    {
                        throw new YamlException(seq.Start, seq.End, "YAML nesting depth exceeds allowed bounds.");
                    }

                    totalEvents++;
                    break;
                case MappingEnd or SequenceEnd:
                    totalEvents++;
                    if (frames.Count > 0)
                    {
                        AnchorFrame completed = frames.Pop();
                        completed.Events++;
                        if (completed.Anchor is { } completedAnchor)
                        {
                            anchors[completedAnchor] = (completed.Bytes, completed.Events);
                        }

                        if (frames.Count > 0)
                        {
                            AnchorFrame parent = frames.Peek();
                            parent.Bytes += completed.Bytes;
                            parent.Events += completed.Events;
                        }
                    }

                    break;
                case Scalar scalar:
                    long bytes = Encoding.UTF8.GetByteCount(scalar.Value) + 1;
                    totalBytes += bytes;
                    totalEvents++;
                    if (!scalar.Anchor.IsEmpty)
                    {
                        anchors[scalar.Anchor.Value] = (bytes, 1);
                    }

                    if (frames.Count > 0)
                    {
                        AnchorFrame parent = frames.Peek();
                        parent.Bytes += bytes;
                        parent.Events += 1;
                    }

                    break;
                case AnchorAlias alias:
                    aliases++;
                    (long aliasBytes, long aliasEvents) = anchors.TryGetValue(alias.Value.Value, out (long Bytes, long Events) cost)
                        ? cost
                        : (1L, 1L);
                    totalBytes += aliasBytes;
                    totalEvents += aliasEvents;
                    if (frames.Count > 0)
                    {
                        AnchorFrame parent = frames.Peek();
                        parent.Bytes += aliasBytes;
                        parent.Events += aliasEvents;
                    }

                    if (aliases > maximumAliases || totalBytes > maximumExpandedBytes || totalEvents > maximumExpandedEvents)
                    {
                        throw new YamlException(alias.Start, alias.End, "YAML alias expansion exceeds allowed bounds.");
                    }

                    break;
                default:
                    totalEvents++;
                    break;
            }

            if (totalBytes > maximumExpandedBytes || totalEvents > maximumExpandedEvents)
            {
                throw new YamlException(current.Start, current.End, "YAML document exceeds allowed complexity bounds.");
            }
        }
    }

    private sealed class AnchorFrame(string? anchor, long bytes, long events)
    {
        public string? Anchor { get; } = anchor;
        public long Bytes { get; set; } = bytes;
        public long Events { get; set; } = events;
    }
}
