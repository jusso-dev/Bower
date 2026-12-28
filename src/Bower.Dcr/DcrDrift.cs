using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Bower.Dcr;

public enum FindingLevel
{
    Info,
    Warning,
    Error
}

public sealed record DcrFinding(FindingLevel Level, string Code, string Detail);

/// <summary>
/// Compares deployed Azure resources (DCR and table JSON from ARM or `az ... show`)
/// with what Bower expects, and lints schemas and transformations for known traps.
/// </summary>
public static partial class DcrDrift
{
    /// <summary>Azure rejects transformations longer than this.</summary>
    public const int MaximumTransformLength = 15_360;

    /// <summary>Maximum ARM DCR or table JSON size accepted by drift comparison (4 MiB).</summary>
    public const int MaximumResourceJsonBytes = 4 * 1024 * 1024;

    private static readonly HashSet<string> ReservedColumns = new(
        ["TenantId", "Type", "SourceSystem", "MG", "ManagementGroupName", "Computer", "RawData",
         "_ResourceId", "_SubscriptionId", "_ItemId", "_IsBillable", "_BilledSize", "_TimeReceived"],
        StringComparer.OrdinalIgnoreCase);

    private static readonly JsonDocumentOptions StrictJson = new()
    {
        AllowDuplicateProperties = false,
        MaxDepth = 64
    };

    public static IReadOnlyList<DcrFinding> CompareRule(string deployedRuleJson, SentinelSchema expected)
    {
        ArgumentNullException.ThrowIfNull(deployedRuleJson);
        ArgumentNullException.ThrowIfNull(expected);
        List<DcrFinding> findings = [];
        JsonObject root = ParseObject(deployedRuleJson, "DCR");
        JsonObject properties = root["properties"] as JsonObject ?? root;

        string? kind = ReadString(root["kind"]);
        if (!string.Equals(kind, "Direct", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new(FindingLevel.Info, "rule-not-direct",
                $"DCR kind is '{kind ?? "(none)"}'. Bower expects 'Direct' so the rule exposes its own ingestion endpoint; a DCE is then needed only for Private Link."));
        }

        JsonObject? declarations = properties["streamDeclarations"] as JsonObject;
        JsonObject? stream = declarations?[expected.StreamName] as JsonObject;
        if (stream is null)
        {
            findings.Add(new(FindingLevel.Error, "stream-missing",
                $"Stream declaration '{expected.StreamName}' is not deployed."));
        }
        else
        {
            Dictionary<string, string> deployed = Columns(stream["columns"] as JsonArray, "stream-column-duplicate", findings);
            foreach (StreamColumn column in expected.StreamColumns)
            {
                if (!deployed.TryGetValue(column.Name, out string? type))
                {
                    findings.Add(new(FindingLevel.Error, "stream-column-missing",
                        $"Stream column '{column.Name}' is missing; the value is dropped at ingestion."));
                }
                else if (!TypesMatch(type, column.Type))
                {
                    findings.Add(new(FindingLevel.Error, "stream-column-type",
                        $"Stream column '{column.Name}' is '{type}', expected '{column.Type}'."));
                }
            }

            foreach (string extra in deployed.Keys.Except(expected.StreamColumns.Select(c => c.Name), StringComparer.Ordinal))
            {
                findings.Add(new(FindingLevel.Info, "stream-column-extra",
                    $"Stream column '{extra}' is deployed but Bower does not send it."));
            }
        }

        JsonObject? flow = (properties["dataFlows"] as JsonArray)?
            .OfType<JsonObject>()
            .FirstOrDefault(item => (item["streams"] as JsonArray)?
                .Any(name => string.Equals(ReadString(name), expected.StreamName, StringComparison.Ordinal)) == true);
        if (flow is null)
        {
            findings.Add(new(FindingLevel.Error, "dataflow-missing",
                $"No data flow consumes '{expected.StreamName}'; ingested events are discarded."));
            return findings;
        }

        string? output = ReadString(flow["outputStream"]);
        if (!string.Equals(output, expected.OutputStream, StringComparison.Ordinal))
        {
            findings.Add(new(FindingLevel.Error, "output-stream",
                $"Data flow writes to '{output ?? "(none)"}', expected '{expected.OutputStream}'."));
        }

        string transform = ReadString(flow["transformKql"]) ?? "source";
        if (!string.Equals(Normalise(transform), Normalise(expected.TransformKql()), StringComparison.Ordinal))
        {
            findings.Add(new(FindingLevel.Warning, "transform-drift",
                "Deployed transformKql differs from the transformation Bower generates. Regenerate with `bower dcr generate` or review the change."));
        }

        findings.AddRange(LintTransform(transform));
        return findings;
    }

    public static IReadOnlyList<DcrFinding> CompareTable(string deployedTableJson, SentinelSchema expected, int minimumTotalRetentionDays = 365)
    {
        ArgumentNullException.ThrowIfNull(deployedTableJson);
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentOutOfRangeException.ThrowIfNegative(minimumTotalRetentionDays);
        List<DcrFinding> findings = [];
        JsonObject root = ParseObject(deployedTableJson, "table");
        JsonObject properties = root["properties"] as JsonObject ?? root;
        JsonObject? schema = properties["schema"] as JsonObject;
        Dictionary<string, string> deployed = Columns(schema?["columns"] as JsonArray, "table-column-duplicate", findings);
        foreach (TableColumn column in expected.TableColumns)
        {
            if (!deployed.TryGetValue(column.Name, out string? type))
            {
                findings.Add(new(FindingLevel.Error, "table-column-missing",
                    $"Table column '{column.Name}' is missing; the transformation cannot write it."));
            }
            else if (!TypesMatch(type, column.Type))
            {
                findings.Add(new(FindingLevel.Error, "table-column-type",
                    $"Table column '{column.Name}' is '{type}', expected '{column.Type}'."));
            }
        }

        int? total = ReadInt(properties, "totalRetentionInDays") ?? ReadInt(properties, "retentionInDays");
        if (total is null || total < minimumTotalRetentionDays)
        {
            findings.Add(new(FindingLevel.Warning, "retention-short",
                $"Total retention is {total?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "unknown"} days; ISM event logging guidance expects at least {minimumTotalRetentionDays}."));
        }

        return findings;
    }

    /// <summary>Validates table column names against Log Analytics naming rules.</summary>
    public static IReadOnlyList<DcrFinding> LintSchema(SentinelSchema schema)
    {
        ArgumentNullException.ThrowIfNull(schema);
        List<DcrFinding> findings = [];
        if (string.IsNullOrEmpty(schema.TableName) || !schema.TableName.EndsWith("_CL", StringComparison.Ordinal))
        {
            findings.Add(new(FindingLevel.Error, "table-name", "Custom tables must end in _CL."));
        }

        if (schema.TableColumns.FirstOrDefault(column => column.Name == "TimeGenerated") is not { Type: "datetime" })
        {
            findings.Add(new(FindingLevel.Error, "time-generated", "Tables need a TimeGenerated datetime column."));
        }

        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (TableColumn column in schema.TableColumns)
        {
            if (string.IsNullOrEmpty(column.Name) || !ColumnName().IsMatch(column.Name) || ReservedColumns.Contains(column.Name))
            {
                findings.Add(new(FindingLevel.Error, "column-name",
                    $"Column '{column.Name}' is reserved or invalid (start with a letter; letters, digits, underscore; 45 characters max)."));
            }
            else if (!seen.Add(column.Name))
            {
                findings.Add(new(FindingLevel.Error, "column-duplicate",
                    $"Column '{column.Name}' is defined more than once."));
            }
        }

        return findings;
    }

    /// <summary>Flags transformation patterns that silently lose data.</summary>
    public static IReadOnlyList<DcrFinding> LintTransform(string transformKql)
    {
        ArgumentNullException.ThrowIfNull(transformKql);
        List<DcrFinding> findings = [];
        if (transformKql.Length > MaximumTransformLength)
        {
            findings.Add(new(FindingLevel.Error, "transform-too-long",
                $"transformKql is {transformKql.Length} characters; Azure's limit is {MaximumTransformLength}."));
        }

        if (RegexParse().IsMatch(transformKql))
        {
            findings.Add(new(FindingLevel.Warning, "parse-regex-full-match",
                "`parse kind=regex` must match the whole value; a partial match leaves every extracted column empty without an error."));
        }

        foreach (Match match in ParseStatement().Matches(transformKql))
        {
            int columns = match.Value.Count(c => c == ':');
            if (columns > 10)
            {
                findings.Add(new(FindingLevel.Warning, "parse-too-many-columns",
                    "A `parse` statement extracts more than 10 columns; transformations support at most 10 per parse."));
            }
        }

        if (transformKql.Contains("| where", StringComparison.OrdinalIgnoreCase)
            && !transformKql.Contains("schemaVersion", StringComparison.Ordinal))
        {
            findings.Add(new(FindingLevel.Info, "filter-present",
                "The transformation filters rows. Filtered rows are dropped without an error; confirm the filter matches Bower's policy."));
        }

        return findings;
    }

    private static Dictionary<string, string> Columns(JsonArray? columns, string duplicateCode, List<DcrFinding> findings)
    {
        Dictionary<string, string> result = new(StringComparer.Ordinal);
        HashSet<string> reportedDuplicates = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> seenIgnoreCase = new(StringComparer.OrdinalIgnoreCase);
        foreach (JsonObject column in columns?.OfType<JsonObject>() ?? [])
        {
            string? name = ReadString(column["name"]);
            string? type = ReadString(column["type"]);
            if (name is not null && type is not null)
            {
                if (!seenIgnoreCase.Add(name) && reportedDuplicates.Add(name))
                {
                    findings.Add(new(FindingLevel.Error, duplicateCode,
                        $"Column '{name}' is defined more than once."));
                }

                result.TryAdd(name, type);
            }
        }

        return result;
    }

    private static string? ReadString(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue(out string? text) ? text : null;

    private static bool TypesMatch(string deployed, string expected) =>
        string.Equals(deployed, expected, StringComparison.OrdinalIgnoreCase);

    private static int? ReadInt(JsonObject properties, string name) =>
        properties[name] is JsonValue value && value.TryGetValue(out int result) ? result : null;

    private static string Normalise(string kql) => Whitespace().Replace(kql, " ").Trim();

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static JsonObject ParseObject(string json, string what)
    {
        if (json.StartsWith('\uFEFF'))
        {
            json = json[1..];
        }

        if (Encoding.UTF8.GetByteCount(json) > MaximumResourceJsonBytes)
        {
            throw new InvalidDataException($"Deployed {what} JSON exceeds {MaximumResourceJsonBytes} bytes.");
        }

        try
        {
            // Validate strict UTF-16 encoding and reject escaped lone surrogates before lazy JsonNode parsing.
            byte[] utf8 = StrictUtf8.GetBytes(json);
            Utf8JsonReader reader = new(utf8, new JsonReaderOptions { MaxDepth = StrictJson.MaxDepth });
            while (reader.Read())
            {
                if (reader.TokenType is JsonTokenType.String or JsonTokenType.PropertyName)
                {
                    string decoded = reader.GetString()!;
                    if (ContainsUnpairedSurrogate(decoded))
                    {
                        throw new InvalidDataException($"Deployed {what} JSON contains an unpaired UTF-16 surrogate.");
                    }
                }
            }

            return JsonNode.Parse(utf8, documentOptions: StrictJson) as JsonObject
                ?? throw new InvalidDataException($"Deployed {what} JSON must be an object.");
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            throw new InvalidDataException($"Deployed {what} JSON is invalid.", exception);
        }
    }

    private static bool ContainsUnpairedSurrogate(string value)
    {
        for (int index = 0; index < value.Length; index++)
        {
            char current = value[index];
            if (!char.IsSurrogate(current))
            {
                continue;
            }

            if (char.IsHighSurrogate(current)
                && index + 1 < value.Length
                && char.IsLowSurrogate(value[index + 1]))
            {
                index++;
                continue;
            }

            return true;
        }

        return false;
    }

    [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant)]
    private static partial Regex Whitespace();

    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9_]{0,44}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ColumnName();

    [GeneratedRegex(@"parse\s+kind\s*=\s*regex", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RegexParse();

    [GeneratedRegex(@"\|\s*parse\b[^|]*", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ParseStatement();
}
