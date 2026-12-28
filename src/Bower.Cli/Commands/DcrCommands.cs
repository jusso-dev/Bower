using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bower.Dcr;
using Bower.Evidence;

namespace Bower.Cli.Commands;

internal static class DcrCommands
{
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    /// <summary>bower dcr generate [--out FILE] [--rule-name NAME] [--retention-days N] [--total-retention-days N] [--plan Analytics|Basic]</summary>
    public static int Generate(string[] args)
    {
        string? outputPath = CliOptions.Get(args, "--out") is { } rawOut
            ? CliOptions.ValidatePath(rawOut, "--out")
            : null;
        JsonObject template = DcrTemplateGenerator.Generate(new DcrTemplateOptions
        {
            RuleName = CliOptions.Get(args, "--rule-name") ?? "bower-dcr",
            Plan = CliOptions.Get(args, "--plan") ?? "Analytics",
            RetentionInDays = CliOptions.Int(args, "--retention-days", 90),
            TotalRetentionInDays = CliOptions.Int(args, "--total-retention-days", 365)
        });
        string json = template.ToJsonString(Indented);
        if (outputPath is not null)
        {
            File.WriteAllText(outputPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            Console.WriteLine($"Wrote {outputPath}. Deploy with: az deployment group create -g <rg> -f {outputPath} -p workspaceName=<workspace>");
        }
        else
        {
            Console.WriteLine(json);
        }

        return 0;
    }

    /// <summary>
    /// bower dcr diff (--rule FILE | --dcr-resource-id ID) [--table FILE | --workspace-resource-id ID] [--credential MODE]
    /// Exit code 1 when any error-level drift is found.
    /// </summary>
    public static Task<int> DiffAsync(string[] args) => DiffAsync(args, armOverride: null, Console.Out);

    internal static async Task<int> DiffAsync(string[] args, IArmReader? armOverride, TextWriter output)
    {
        SentinelSchema schema = SentinelSchema.Default;
        List<DcrFinding> findings = [.. DcrDrift.LintSchema(schema)];
        string? ruleFile = CliOptions.Get(args, "--rule");
        string? ruleId = CliOptions.Get(args, "--dcr-resource-id");
        string? tableFile = CliOptions.Get(args, "--table");
        string? workspaceId = CliOptions.Get(args, "--workspace-resource-id");
        if (ruleFile is not null && ruleId is not null)
        {
            throw new ArgumentException("Provide either --rule FILE or --dcr-resource-id ID, not both.");
        }

        if (tableFile is not null && workspaceId is not null)
        {
            throw new ArgumentException("Provide either --table FILE or --workspace-resource-id ID, not both.");
        }

        using HttpClient? armHttp = armOverride is null && (ruleId is not null || workspaceId is not null)
            ? CliOptions.CreateHttpClient(null, AzureResources.HttpTimeout)
            : null;
        IArmReader? arm = armOverride ?? (armHttp is null
            ? null
            : AzureResources.CreateReader(armHttp, CliOptions.Get(args, "--credential")));

        string? ruleJson = ruleFile is not null
            ? CliOptions.ReadBoundedText(ruleFile, CliOptions.MaximumJsonInputBytes, "DCR rule file")
            : ruleId is not null
                ? (await AzureResources.GetRuleAsync(arm!, ruleId))?.ToJsonString()
                    ?? throw new InvalidOperationException("DCR not found or not readable with this credential.")
                : null;
        if (ruleJson is null)
        {
            throw new ArgumentException("Provide --rule FILE or --dcr-resource-id ID.");
        }

        findings.AddRange(DcrDrift.CompareRule(ruleJson, schema));

        string? tableJson = tableFile is not null
            ? CliOptions.ReadBoundedText(tableFile, CliOptions.MaximumJsonInputBytes, "Table file")
            : workspaceId is not null
                ? (await AzureResources.GetTableAsync(arm!, workspaceId, schema.TableName))?.ToJsonString()
                    ?? throw new InvalidOperationException($"{schema.TableName} not found or not readable with this credential.")
                : null;
        if (tableJson is not null)
        {
            findings.AddRange(DcrDrift.CompareTable(tableJson, schema));
        }

        foreach (DcrFinding finding in findings)
        {
            output.WriteLine($"{finding.Level.ToString().ToUpperInvariant(),-7} {finding.Code,-26} {finding.Detail}");
        }

        if (findings.Count == 0)
        {
            output.WriteLine("OK      no drift          Deployed DCR matches Bower's schema.");
        }

        return findings.Any(finding => finding.Level == FindingLevel.Error) ? 1 : 0;
    }
}
