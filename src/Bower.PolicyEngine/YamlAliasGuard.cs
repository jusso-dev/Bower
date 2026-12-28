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
        int maximumExpandedEvents,
        bool rejectDuplicateKeys = false)
    {
        Parser parser = new(new StringReader(yaml));
        Dictionary<string, (long Bytes, long Events)> anchors = new(StringComparer.Ordinal);
        Dictionary<string, string> scalarAnchors = new(StringComparer.Ordinal);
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
                    if (!map.Anchor.IsEmpty)
                    {
                        scalarAnchors.Remove(map.Anchor.Value);
                    }

                    frames.Push(new AnchorFrame(
                        map.Anchor.IsEmpty ? null : map.Anchor.Value,
                        0,
                        1,
                        isMapping: true,
                        rejectDuplicateKeys ? new HashSet<string>(StringComparer.Ordinal) : null));
                    if (frames.Count > MaximumNestingDepth)
                    {
                        throw new YamlException(map.Start, map.End, "YAML nesting depth exceeds allowed bounds.");
                    }

                    totalEvents++;
                    break;
                case SequenceStart seq:
                    if (!seq.Anchor.IsEmpty)
                    {
                        scalarAnchors.Remove(seq.Anchor.Value);
                    }

                    frames.Push(new AnchorFrame(
                        seq.Anchor.IsEmpty ? null : seq.Anchor.Value,
                        0,
                        1,
                        isMapping: false,
                        keys: null));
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
                            scalarAnchors.Remove(completedAnchor);
                        }

                        if (frames.Count > 0)
                        {
                            AnchorFrame parent = frames.Peek();
                            parent.Bytes += completed.Bytes;
                            parent.Events += completed.Events;
                            if (parent.IsMapping)
                            {
                                parent.ExpectingKey = !parent.ExpectingKey;
                            }
                        }
                    }

                    break;
                case Scalar scalar:
                    if (ContainsUnpairedSurrogate(scalar.Value))
                    {
                        throw new YamlException(scalar.Start, scalar.End, "YAML scalar contains an unpaired UTF-16 surrogate.");
                    }

                    long bytes = Encoding.UTF8.GetByteCount(scalar.Value) + 1;
                    totalBytes += bytes;
                    totalEvents++;
                    if (!scalar.Anchor.IsEmpty)
                    {
                        anchors[scalar.Anchor.Value] = (bytes, 1);
                        scalarAnchors[scalar.Anchor.Value] = scalar.Value;
                    }

                    if (frames.Count > 0)
                    {
                        AnchorFrame parent = frames.Peek();
                        parent.Bytes += bytes;
                        parent.Events += 1;
                        if (parent.IsMapping)
                        {
                            if (parent.ExpectingKey && parent.Keys is not null && !parent.Keys.Add(scalar.Value))
                            {
                                throw new YamlException(scalar.Start, scalar.End, $"Duplicate YAML key '{scalar.Value}'.");
                            }

                            parent.ExpectingKey = !parent.ExpectingKey;
                        }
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
                        if (parent.IsMapping)
                        {
                            if (parent.ExpectingKey
                                && parent.Keys is not null
                                && scalarAnchors.TryGetValue(alias.Value.Value, out string? resolvedKey)
                                && !parent.Keys.Add(resolvedKey))
                            {
                                throw new YamlException(alias.Start, alias.End, $"Duplicate YAML key '{resolvedKey}'.");
                            }

                            parent.ExpectingKey = !parent.ExpectingKey;
                        }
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

    private static bool ContainsUnpairedSurrogate(string value)
    {
        for (int index = 0; index < value.Length; index++)
        {
            char current = value[index];
            if (char.IsHighSurrogate(current))
            {
                if (index + 1 >= value.Length || !char.IsLowSurrogate(value[index + 1]))
                {
                    return true;
                }

                index++;
            }
            else if (char.IsLowSurrogate(current))
            {
                return true;
            }
        }

        return false;
    }

    private sealed class AnchorFrame(string? anchor, long bytes, long events, bool isMapping, HashSet<string>? keys)
    {
        public string? Anchor { get; } = anchor;
        public long Bytes { get; set; } = bytes;
        public long Events { get; set; } = events;
        public bool IsMapping { get; } = isMapping;
        public bool ExpectingKey { get; set; } = isMapping;
        public HashSet<string>? Keys { get; } = keys;
    }
}
