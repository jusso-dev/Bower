using System.Collections.Frozen;
using System.Globalization;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using Bower.Contracts;
using Bower.Pipeline;
using Bower.Pipeline.Transforms;

namespace Bower.Packs;

/// <summary>
/// One bounded JSON record to an allowlisted semantic event. Never forwards raw fields.
/// Order: parse, signed transform program (optional), match and semantic mapping; the
/// caller then redacts, selects and queues the mapped envelope. A transform failure throws
/// <see cref="TransformException"/> with a metadata-only code; callers quarantine.
/// </summary>
public static class PackRuntime
{
    public const int MaximumRecordBytes = 32 * 1024;

    private sealed record CompiledParser(
        CustomLogRuntimeMapping Mapping,
        FrozenDictionary<string, CustomLogField> FieldsBySource,
        (string LabelKey, string SourceName)[] LabelMappings,
        TransformProgram? Program);

    private static readonly ConditionalWeakTable<CustomLogParserConfiguration, CompiledParser> Compiled = new();

    /// <param name="evaluationTime">
    /// The only time a transform can read (<c>now()</c> and the RFC 3164 year).
    /// </param>
    public static SecurityEventEnvelope? Parse(CustomLogParserConfiguration parser, string raw, DateTimeOffset evaluationTime)
    {
        ArgumentNullException.ThrowIfNull(parser);
        ArgumentNullException.ThrowIfNull(raw);
        if (raw.StartsWith('\uFEFF'))
        {
            raw = raw[1..];
        }

        if (Encoding.UTF8.GetByteCount(raw) > MaximumRecordBytes)
        {
            throw new InvalidDataException("pack-record-too-large");
        }

        CompiledParser compiled = Compiled.GetValue(parser, static config =>
        {
            if (config.Runtime is not { } runtime || CustomLogParser.ValidateConfiguration(config).Count != 0)
            {
                throw new InvalidDataException("pack-parser-inactive");
            }

            TransformProgram? program = runtime.ToTransformDefinition(config.Fields) is { } definition
                ? TransformProgram.Compile(definition)
                : null;
            FrozenDictionary<string, CustomLogField> fieldsBySource = config.Fields
                .ToFrozenDictionary(static field => field.SourceName, StringComparer.Ordinal);
            (string, string)[] labelMappings = runtime.Fields
                .Where(static pair => pair.Key.StartsWith("labels.", StringComparison.Ordinal))
                .Select(static pair => (pair.Key[7..], pair.Value))
                .ToArray();
            return new CompiledParser(runtime, fieldsBySource, labelMappings, program);
        });

        CustomLogRuntimeMapping mapping = compiled.Mapping;
        using JsonDocument document = ParseRecordDocument(raw);
        JsonElement root = document.RootElement;
        try
        {
            if (root.ValueKind != JsonValueKind.Object || root.EnumerateObject().Count() > 64 || HasDuplicates(root))
            {
                throw new InvalidDataException("pack-record-invalid");
            }
        }
        catch (InvalidOperationException)
        {
            throw new InvalidDataException("pack-record-invalid");
        }

        using JsonDocument? transformed = Transform(compiled.Program, root, evaluationTime);
        if (transformed is not null)
        {
            root = transformed.RootElement;
        }

        string Read(string name)
        {
            if (!root.TryGetProperty(name, out JsonElement value) || value.ValueKind != JsonValueKind.String)
            {
                throw new InvalidDataException("pack-field-invalid");
            }

            string? text;
            try
            {
                text = value.GetString();
            }
            catch (InvalidOperationException)
            {
                throw new InvalidDataException("pack-field-invalid");
            }

            if (text is null || string.IsNullOrWhiteSpace(text) || text.Length > 2048)
            {
                throw new InvalidDataException("pack-field-invalid");
            }

            CustomLogField field = compiled.FieldsBySource[name];
            bool valid = field.Type switch
            {
                CustomLogValueType.Text => true,
                CustomLogValueType.DateTime => TryTimestamp(text, out _),
                CustomLogValueType.IpAddress => IsAddress(text),
                CustomLogValueType.WholeNumber => long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out _),
                CustomLogValueType.Boolean => text is "true" or "false",
                _ => false
            };
            return valid ? text : throw new InvalidDataException("pack-field-type-invalid");
        }

        string? ReadOptional(string name)
        {
            if (!root.TryGetProperty(name, out JsonElement value) || value.ValueKind == JsonValueKind.Null)
            {
                return null;
            }

            return Read(name);
        }

        foreach ((string field, string expected) in mapping.Match)
        {
            if (!string.Equals(Read(field), expected, StringComparison.Ordinal))
            {
                return null; // Unknown or unapproved source actions never become semantic events.
            }
        }

        string? Mapped(string target) => mapping.Fields.TryGetValue(target, out string? source) ? Read(source) : null;
        string? MappedOptional(string target) => mapping.Fields.TryGetValue(target, out string? source) ? ReadOptional(source) : null;
        string id = Mapped("eventId")!;
        string timestamp = Mapped("timeGenerated")!;
        if (id.Length > 128 || !TryTimestamp(timestamp, out DateTimeOffset generated))
        {
            throw new InvalidDataException("pack-identity-or-time-invalid");
        }

        string category = Mapped("eventCategory") ?? mapping.EventCategory;
        string action = Mapped("eventAction") ?? mapping.EventAction;
        string resultText = Mapped("eventResult") ?? mapping.EventResult;
        if (category.Length > 128 || action.Length > 128
            || resultText is not ("success" or "failure" or "denied" or "unknown"))
        {
            throw new InvalidDataException("pack-field-invalid");
        }

        string? username = Mapped("actor.username");
        string? userId = Mapped("actor.userId");
        string? ip = MappedOptional("source.ipAddress");
        if (ip is not null && !IsAddress(ip))
        {
            throw new InvalidDataException("pack-source-invalid");
        }

        string? targetType = Mapped("target.type");
        string? targetId = MappedOptional("target.id");
        string? targetName = MappedOptional("target.name");
        if (targetType is null && (targetId is not null || targetName is not null))
        {
            throw new InvalidDataException("pack-field-invalid");
        }

        Dictionary<string, string>? labels = null;
        foreach ((string labelKey, string source) in compiled.LabelMappings)
        {
            if (ReadOptional(source) is { } labelValue)
            {
                labels ??= new Dictionary<string, string>(StringComparer.Ordinal);
                labels[labelKey] = labelValue;
            }
        }

        string? correlation = Mapped("request.correlationId");
        return new SecurityEventEnvelope
        {
            SchemaVersion = SecurityEventEnvelope.CurrentSchemaVersion,
            EventId = id,
            EventOriginalId = id,
            TimeGenerated = generated,
            EventCategory = category,
            EventType = mapping.EventType,
            EventAction = action,
            EventResult = Enum.Parse<EventResult>(resultText, ignoreCase: true),
            EventOutcomeReason = MappedOptional("eventOutcomeReason"),
            Application = new ApplicationContext { Name = mapping.ApplicationName, Environment = mapping.Environment },
            Actor = username is null && userId is null ? null : new ActorContext { Username = username, UserId = userId },
            Target = targetType is null ? null : new TargetContext { Type = targetType, Id = targetId, Name = targetName },
            Source = ip is null ? null : new SourceContext { IpAddress = ip },
            Request = correlation is null ? null : new RequestContext { CorrelationId = correlation },
            Labels = labels
        };
    }

    /// <summary>
    /// Runs the parser's transform program, if any, and returns the output record. Input the
    /// transform cannot represent is a malformed record (<c>pack-record-invalid</c>), as it is
    /// consistently; every other transform failure propagates its code.
    /// </summary>
    private static JsonDocument? Transform(
        TransformProgram? program,
        JsonElement root,
        DateTimeOffset evaluationTime)
    {
        if (program is null)
        {
            return null;
        }

        TransformOutput output;
        try
        {
            output = program.Execute(root, evaluationTime);
        }
        catch (TransformException exception) when (exception.Code == TransformErrorCodes.InputInvalid)
        {
            throw new InvalidDataException("pack-record-invalid");
        }

        return JsonDocument.Parse(
            output.RecordJson,
            new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 64 });
    }

    private static bool IsAddress(string text)
    {
        if (string.IsNullOrEmpty(text)
            || !text.All(static character => char.IsAsciiHexDigit(character) || character is ':' or '.')
            || !IPAddress.TryParse(text, out IPAddress? address))
        {
            return false;
        }

        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) { return text == address.ToString(); }
        if (!text.Contains('.')) { return true; }
        string ipv4 = text[(text.LastIndexOf(':') + 1)..];
        return IPAddress.TryParse(ipv4, out IPAddress? embedded) && ipv4 == embedded.ToString();
    }

    private static bool TryTimestamp(string text, out DateTimeOffset value)
    {
        value = default;
        return text.Contains('T') && (text.EndsWith('Z') || (text.Length >= 6 && text[^6] is '+' or '-' && text[^3] == ':'))
            && DateTimeOffset.TryParseExact(text, "yyyy-MM-dd\'T\'HH:mm:ss.FFFFFFFK", CultureInfo.InvariantCulture, DateTimeStyles.None, out value);
    }

    private static JsonDocument ParseRecordDocument(string raw)
    {
        try
        {
            return JsonDocument.Parse(raw, new JsonDocumentOptions { MaxDepth = 16 });
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException)
        {
            throw new InvalidDataException("pack-record-invalid");
        }
    }

    private static bool HasDuplicates(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            HashSet<string> names = new(StringComparer.Ordinal);
            return element.EnumerateObject().Any(property => !names.Add(property.Name) || HasDuplicates(property.Value));
        }

        return element.ValueKind == JsonValueKind.Array && element.EnumerateArray().Any(HasDuplicates);
    }
}
