using System.ComponentModel;
using System.Text;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;
using Model = Bower.Redaction.Privacy;

namespace Bower.Redaction.Privacy.Yaml;

/// <summary>
/// Reflection-free YAML binding for <see cref="Model.PrivacyProfileDocument"/> (Native AOT
/// safe). YamlDotNet's static context needs settable properties, so YAML binds to the
/// mutable mirrors below and is copied into the immutable model. Semantics match the former
/// reflection deserializer: camelCase keys, unknown keys fail, missing keys keep the model
/// defaults and explicit nulls stay null.
/// </summary>
internal static class PrivacyProfileYamlReader
{
    private const int MaximumAliases = 32;
    private const int MaximumExpandedEvents = 16_384;
    private const long MaximumExpandedBytes = 262_144;

    private static readonly IDeserializer Deserializer = new StaticDeserializerBuilder(new PrivacyProfileYamlContext())
        .WithNamingConvention(CamelCaseNamingConvention.Instance)
        .Build();

    public static Model.PrivacyProfileDocument? Read(string yaml)
    {
        RequireBoundedAliases(yaml);
        return Deserializer.Deserialize<PrivacyProfileDocument?>(yaml)?.ToModel();
    }

    private static void RequireBoundedAliases(string yaml)
    {
        Parser parser = new(new StringReader(yaml));
        Dictionary<string, (long Bytes, int Events)> anchors = new(StringComparer.Ordinal);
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
                    totalEvents++;
                    break;
                case SequenceStart seq:
                    frames.Push(new AnchorFrame(seq.Anchor.IsEmpty ? null : seq.Anchor.Value, 0, 1));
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
                        parent.Events++;
                    }

                    break;
                case AnchorAlias alias:
                    aliases++;
                    (long aliasBytes, int aliasEvents) = anchors.TryGetValue(alias.Value.Value, out (long Bytes, int Events) cost)
                        ? cost
                        : (1L, 1);
                    totalBytes += aliasBytes;
                    totalEvents += aliasEvents;
                    if (frames.Count > 0)
                    {
                        AnchorFrame parent = frames.Peek();
                        parent.Bytes += aliasBytes;
                        parent.Events += aliasEvents;
                    }

                    if (aliases > MaximumAliases || totalBytes > MaximumExpandedBytes || totalEvents > MaximumExpandedEvents)
                    {
                        throw new YamlException(alias.Start, alias.End, "YAML alias expansion exceeds allowed bounds.");
                    }

                    break;
                default:
                    totalEvents++;
                    break;
            }

            if (totalBytes > MaximumExpandedBytes || totalEvents > MaximumExpandedEvents)
            {
                throw new YamlException(current.Start, current.End, "YAML document exceeds allowed complexity bounds.");
            }
        }
    }

    private sealed class AnchorFrame(string? anchor, long bytes, int events)
    {
        public string? Anchor { get; } = anchor;
        public long Bytes { get; set; } = bytes;
        public int Events { get; set; } = events;
    }
}

/// <summary>YamlDotNet static context for privacy profiles. Infrastructure only.</summary>
[EditorBrowsable(EditorBrowsableState.Never)]
[YamlStaticContext]
[YamlSerializable(typeof(PrivacyProfileDocument))]
[YamlSerializable(typeof(PrivacyProfileMetadata))]
[YamlSerializable(typeof(PrivacyFieldRuleDocument))]
[YamlSerializable(typeof(PrivacyCustomDetectorDocument))]
[YamlSerializable(typeof(PrivacyCustomDetectorTestsDocument))]
public partial class PrivacyProfileYamlContext : StaticContext;

internal sealed class PrivacyProfileDocument
{
    public string? ApiVersion { get; set; }

    public string? Kind { get; set; }

    public PrivacyProfileMetadata? Metadata { get; set; }

    public string? DefaultAction { get; set; }

    public Dictionary<string, string> Detectors { get; set; } = [];

    public List<string> Disabled { get; set; } = [];

    public List<string> EnableOptIn { get; set; } = [];

    public List<PrivacyFieldRuleDocument> Fields { get; set; } = [];

    public int? MaximumFieldLength { get; set; }

    public bool? EmitMetadata { get; set; }

    public List<PrivacyCustomDetectorDocument> CustomDetectors { get; set; } = [];

    public List<string> SecretFieldNames { get; set; } = [];

    public Model.PrivacyProfileDocument ToModel() => new()
    {
        ApiVersion = ApiVersion!,
        Kind = Kind!,
        Metadata = Metadata?.ToModel()!,
        DefaultAction = DefaultAction,
        Detectors = Detectors,
        Disabled = Disabled,
        EnableOptIn = EnableOptIn,
        Fields = Fields?.Select(field => field?.ToModel()!).ToList()!,
        MaximumFieldLength = MaximumFieldLength,
        EmitMetadata = EmitMetadata,
        CustomDetectors = CustomDetectors?.Select(detector => detector?.ToModel()!).ToList()!,
        SecretFieldNames = SecretFieldNames
    };
}

internal sealed class PrivacyProfileMetadata
{
    public string? Id { get; set; }

    public string? Version { get; set; }

    public string? Description { get; set; }

    public Model.PrivacyProfileMetadata ToModel() => new()
    {
        Id = Id!,
        Version = Version!,
        Description = Description
    };
}

internal sealed class PrivacyFieldRuleDocument
{
    public string? Path { get; set; }

    public string? Action { get; set; }

    public int? MaxLength { get; set; }

    public Model.PrivacyFieldRuleDocument ToModel() => new()
    {
        Path = Path!,
        Action = Action!,
        MaxLength = MaxLength
    };
}

internal sealed class PrivacyCustomDetectorDocument
{
    public string? Id { get; set; }

    public string? Description { get; set; }

    public string? Pattern { get; set; }

    public bool? IgnoreCase { get; set; }

    public bool? WholeWord { get; set; }

    public string? Action { get; set; }

    public PrivacyCustomDetectorTestsDocument? Tests { get; set; }

    public Model.PrivacyCustomDetectorDocument ToModel() => new()
    {
        Id = Id!,
        Description = Description,
        Pattern = Pattern!,
        IgnoreCase = IgnoreCase,
        WholeWord = WholeWord,
        Action = Action!,
        Tests = Tests?.ToModel()!
    };
}

internal sealed class PrivacyCustomDetectorTestsDocument
{
    public List<string>? Match { get; set; } = [];

    public List<string>? NoMatch { get; set; } = [];

    public Model.PrivacyCustomDetectorTestsDocument ToModel() => new()
    {
        Match = Match!,
        NoMatch = NoMatch!
    };
}
