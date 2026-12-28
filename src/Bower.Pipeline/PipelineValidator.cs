namespace Bower.Pipeline;

public static class PipelineValidator
{
    private const int MaximumNodes = 64;
    private const int MaximumEdges = 256;
    public const int MaximumFanOutPerNode = 16;
    private const int MaximumConfigEntriesPerNode = 64;
    private const int MaximumConfigKeyLength = 128;

    private static readonly string[] SourceTypes =
    [
        "http-collector", "sqlserver", "aws-cloudtrail", "aws-guardduty", "aws-securityhub",
        "aws-cloudwatch", "file-tail", "ama-companion", "ec2-host",
        "syslog", "windows-eventlog", "windows-wef", "docker", "microsoft-cloud", "gcp-audit", "gcp-scc"
    ];

    // Azure Monitor / Sentinel delivery is the "azure-logs-ingestion" output (Logs
    // Ingestion API). There is no separate "azure-monitor" output type.
    // "ama-syslog" is the collector's BOWER_OUTPUT=ama-syslog: the local /dev/log output that Azure
    // Monitor Agent collects on Linux (base64 envelope on one facility, decoded by
    // deploy/bicep/ama-syslog-dcr.bicep). It is not a network syslog sink. See
    // docs/deployment/ama-syslog-output.md.
    // Only outputs the collector can run: OutputNameListTests keeps this list equal to BOWER_OUTPUT.
    private static readonly string[] OutputTypes =
    [
        "azure-logs-ingestion", "ama-spool", "ama-syslog", "http", "relay", "s3"
    ];

    private static readonly HashSet<string> AllowedSourceTypes = new(SourceTypes, StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> AllowedOutputTypes = new(OutputTypes, StringComparer.OrdinalIgnoreCase);

    private static readonly string SupportedSourceTypes = string.Join(", ", SourceTypes);

    private static readonly string SupportedOutputTypes = string.Join(", ", OutputTypes);

    internal static readonly string SupportedKinds = string.Join(", ", Enum.GetNames<PipelineNodeKind>());

    private static readonly HashSet<string> SecretKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "password", "secret", "token", "apikey", "connectionstring", "privatekey",
        "authorization", "clientsecret", "accesskey", "secretkey", "sas", "sastoken",
        "passphrase", "signingkey", "hmackey"
    };

    private static readonly string[] SecretKeyFragments =
    [
        "password", "passphrase", "secret", "apikey", "connectionstring", "privatekey",
        "accesskey", "signingkey", "hmackey", "sastoken", "authtoken", "ingesttoken",
        "bearertoken", "accesstoken", "refreshtoken"
    ];

    private static readonly string[] SecretValuePrefixes =
    [
        "Bearer ", "Splunk ", "SharedAccessSignature ", "-----BEGIN ", "SharedAccessKey=", "AccountKey=",
        "@Microsoft.KeyVault(", "DefaultEndpointsProtocol=", "ghp_", "github_pat_", "glpat-", "xoxb-", "xoxp-", "AKIA",
        "bwe1.", "bwc1."
    ];

    public static PipelineValidationResult Validate(TelemetryPipeline pipeline)
    {
        ArgumentNullException.ThrowIfNull(pipeline);
        List<PipelineValidationIssue> issues = [];
        IReadOnlyList<PipelineNode> nodeList = pipeline.Nodes ?? [];
        IReadOnlyList<PipelineEdge> edgeList = pipeline.Edges ?? [];

        if (string.IsNullOrWhiteSpace(pipeline.Id) || pipeline.Id.Length > 128 || pipeline.Id.Any(char.IsControl) || HasUnpairedSurrogate(pipeline.Id))
        {
            issues.Add(new PipelineValidationIssue("pipeline-id", "Pipeline id is required, must be <= 128 chars and cannot contain control characters."));
        }

        if (string.IsNullOrWhiteSpace(pipeline.Name) || pipeline.Name.Length > 256 || pipeline.Name.Any(char.IsControl) || HasUnpairedSurrogate(pipeline.Name))
        {
            issues.Add(new PipelineValidationIssue("pipeline-name", "Pipeline name is required, must be <= 256 chars and cannot contain control characters."));
        }

        if (string.IsNullOrWhiteSpace(pipeline.Version) || pipeline.Version.Length > 64 || pipeline.Version.Any(char.IsControl) || HasUnpairedSurrogate(pipeline.Version))
        {
            issues.Add(new PipelineValidationIssue("pipeline-version", "Pipeline version is required, must be <= 64 chars and cannot contain control characters."));
        }

        if (pipeline.Description is { } description && (description.Length > 2048 || description.Contains('\0') || HasUnpairedSurrogate(description)))
        {
            issues.Add(new PipelineValidationIssue("pipeline-description", "Pipeline description must be <= 2048 chars and cannot contain NUL bytes or unpaired surrogates."));
        }

        if (pipeline.Tags is { } tags)
        {
            if (tags.Count > 32)
            {
                issues.Add(new PipelineValidationIssue("pipeline-tags", "Pipeline cannot exceed 32 tags."));
            }

            if (tags.Any(tag => string.IsNullOrWhiteSpace(tag) || tag.Length > 64 || tag.Any(char.IsControl) || HasUnpairedSurrogate(tag)))
            {
                issues.Add(new PipelineValidationIssue("pipeline-tags", "Pipeline tags must be non-empty, <= 64 chars and cannot contain control characters."));
            }
        }

        if (nodeList.Count == 0)
        {
            issues.Add(new PipelineValidationIssue("nodes-empty", "Pipeline must contain at least one node."));
        }

        if (nodeList.Count > MaximumNodes)
        {
            issues.Add(new PipelineValidationIssue("nodes-too-many", $"Pipeline cannot exceed {MaximumNodes} nodes."));
        }

        if (edgeList.Count > MaximumEdges)
        {
            issues.Add(new PipelineValidationIssue("edges-too-many", $"Pipeline cannot exceed {MaximumEdges} edges."));
        }

        Dictionary<string, PipelineNode> nodes = new(StringComparer.Ordinal);
        foreach (PipelineNode node in nodeList)
        {
            if (node is null || string.IsNullOrWhiteSpace(node.Id) || node.Id.Length > 128 || node.Id.Any(char.IsControl) || HasUnpairedSurrogate(node.Id) || !nodes.TryAdd(node.Id, node))
            {
                issues.Add(new PipelineValidationIssue("node-id", "Node ids must be unique, non-empty, <= 128 chars and cannot contain control characters.", node?.Id));
                continue;
            }

            ValidateNode(node, issues);
        }

        HashSet<(string From, string To)> seenEdges = [];
        Dictionary<string, int> fanOutCounts = new(StringComparer.Ordinal);
        foreach (PipelineEdge edge in edgeList)
        {
            if (edge is null || string.IsNullOrWhiteSpace(edge.From) || string.IsNullOrWhiteSpace(edge.To)
                || !nodes.ContainsKey(edge.From) || !nodes.ContainsKey(edge.To))
            {
                issues.Add(
                    new PipelineValidationIssue(
                        "edge-unknown-node",
                        $"Edge '{SanitizeForMessage(edge?.From)}' -> '{SanitizeForMessage(edge?.To)}' references unknown node."));
                continue;
            }

            if (string.Equals(edge.From, edge.To, StringComparison.Ordinal))
            {
                issues.Add(new PipelineValidationIssue("edge-self", "Self-edges are not allowed.", edge.From));
            }
            else if (!seenEdges.Add((edge.From, edge.To)))
            {
                issues.Add(new PipelineValidationIssue("edge-duplicate", $"Duplicate edge '{edge.From}' -> '{edge.To}' is not allowed.", edge.From));
            }
            else
            {
                fanOutCounts[edge.From] = fanOutCounts.GetValueOrDefault(edge.From) + 1;
            }
        }

        foreach ((string nodeId, int outgoing) in fanOutCounts)
        {
            if (outgoing > MaximumFanOutPerNode)
            {
                issues.Add(new PipelineValidationIssue(
                    "fan-out-exceeded",
                    $"Node '{nodeId}' has {outgoing} outgoing edges; fan-out cannot exceed {MaximumFanOutPerNode}.",
                    nodeId));
            }
        }

        // A node with no edges is never reached and never delivers: flag it instead of
        // silently ignoring it. Duplicate and empty ids are reported above.
        HashSet<string> connected = new(StringComparer.Ordinal);
        foreach (PipelineEdge edge in edgeList)
        {
            if (edge is null)
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(edge.From))
            {
                connected.Add(edge.From);
            }

            if (!string.IsNullOrWhiteSpace(edge.To))
            {
                connected.Add(edge.To);
            }
        }

        HashSet<string> reported = new(StringComparer.Ordinal);
        foreach (PipelineNode node in nodeList)
        {
            if (node is not null
                && !string.IsNullOrWhiteSpace(node.Id)
                && !connected.Contains(node.Id)
                && reported.Add(node.Id))
            {
                issues.Add(
                    new PipelineValidationIssue(
                        "node-disconnected",
                        $"Node '{node.Id}' has no edges; connect it to the pipeline or remove it.",
                        node.Id));
            }
        }

        List<string> order = [];
        if (nodes.Count == nodeList.Count &&
            edgeList.All(edge => edge is not null && edge.From is not null && edge.To is not null
                && nodes.ContainsKey(edge.From) && nodes.ContainsKey(edge.To)))
        {
            if (!TryTopologicalSort(nodeList, edgeList, out order, out string? cycleNode))
            {
                issues.Add(new PipelineValidationIssue("cycle", "Pipeline graph contains a cycle.", cycleNode));
            }
        }

        bool hasSource = nodeList.Any(node => node is not null && node.Kind == PipelineNodeKind.Source);
        bool hasOutput = nodeList.Any(node => node is not null && node.Kind == PipelineNodeKind.Output);
        if (!hasSource)
        {
            issues.Add(new PipelineValidationIssue("missing-source", "Pipeline needs at least one source node."));
        }

        if (!hasOutput)
        {
            issues.Add(new PipelineValidationIssue("missing-output", "Pipeline needs at least one output node."));
        }

        return new PipelineValidationResult(issues.Count == 0, issues, order, order.Count);
    }

    /// <summary>
    /// Counts and the longest path through the graph. Edges that reference unknown nodes
    /// are ignored. Throws <see cref="ArgumentException"/> for duplicate or invalid node ids and
    /// <see cref="InvalidOperationException"/> for a cyclic graph, which has no depth.
    /// </summary>
    public static PipelinePerformanceEstimate Estimate(TelemetryPipeline pipeline)
    {
        ArgumentNullException.ThrowIfNull(pipeline);
        IReadOnlyList<PipelineNode> nodeList = pipeline.Nodes ?? [];
        IReadOnlyList<PipelineEdge> edgeList = pipeline.Edges ?? [];
        if (nodeList.Count > MaximumNodes || edgeList.Count > MaximumEdges)
        {
            throw new ArgumentException($"Pipeline cannot exceed {MaximumNodes} nodes or {MaximumEdges} edges; no estimate.");
        }

        Dictionary<string, int> depth = new(StringComparer.Ordinal);
        foreach (PipelineNode node in nodeList)
        {
            if (node is null || string.IsNullOrWhiteSpace(node.Id))
            {
                throw new ArgumentException("Pipeline contains a null node or empty node id; no estimate.");
            }

            if (!depth.TryAdd(node.Id, 0))
            {
                throw new ArgumentException($"Duplicate node id '{node.Id}'; no estimate.");
            }
        }

        List<PipelineEdge> edges = [.. edgeList.Where(edge =>
            edge is not null
            && edge.From is not null
            && edge.To is not null
            && depth.ContainsKey(edge.From)
            && depth.ContainsKey(edge.To))];
        if (!TryTopologicalSort(nodeList, edges, out List<string> order, out _))
        {
            throw new InvalidOperationException("Pipeline graph contains a cycle; no estimate.");
        }

        // Longest path: relax each node's outgoing edges in topological order.
        ILookup<string, string> outgoing = edges.ToLookup(edge => edge.From, edge => edge.To, StringComparer.Ordinal);
        foreach (string current in order)
        {
            foreach (string next in outgoing[current])
            {
                depth[next] = Math.Max(depth[next], depth[current] + 1);
            }
        }

        return new PipelinePerformanceEstimate(
            nodeList.Count,
            edgeList.Count,
            nodeList.Count(node => node.Kind == PipelineNodeKind.Source),
            nodeList.Count(node => node.Kind == PipelineNodeKind.Output),
            depth.Count == 0 ? 0 : depth.Values.Max());
    }

    /// <summary><see cref="Estimate"/>, or null when node ids are duplicated, limits are exceeded or the graph has a cycle.</summary>
    public static PipelinePerformanceEstimate? TryEstimate(TelemetryPipeline pipeline)
    {
        ArgumentNullException.ThrowIfNull(pipeline);
        try
        {
            return Estimate(pipeline);
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    public static TelemetryPipeline CreateTemplate(string templateId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(templateId);
        return templateId.ToLowerInvariant() switch
        {
            "sentinel-app" => new TelemetryPipeline(
                "template-sentinel-app",
                "Application to Sentinel",
                "1.0.0",
                "HTTP collector → redact → policy filter → Azure Logs Ingestion",
                [
                    new PipelineNode("source", PipelineNodeKind.Source, "http-collector"),
                    new PipelineNode("redact", PipelineNodeKind.Redact, "json-redactor"),
                    new PipelineNode("filter", PipelineNodeKind.Filter, "policy-engine"),
                    new PipelineNode("out", PipelineNodeKind.Output, "azure-logs-ingestion")
                ],
                [
                    new PipelineEdge("source", "redact"),
                    new PipelineEdge("redact", "filter"),
                    new PipelineEdge("filter", "out")
                ],
                ["template", "sentinel"]),
            "aws-security" => new TelemetryPipeline(
                "template-aws-security",
                "AWS security to Sentinel",
                "1.0.0",
                "AWS sources → normalise → detect → Azure Logs Ingestion",
                [
                    new PipelineNode("cloudtrail", PipelineNodeKind.Source, "aws-cloudtrail"),
                    new PipelineNode("guardduty", PipelineNodeKind.Source, "aws-guardduty"),
                    new PipelineNode("normalise", PipelineNodeKind.Normalise, "ocsf"),
                    new PipelineNode("detect", PipelineNodeKind.Detect, "sigma"),
                    new PipelineNode("sentinel", PipelineNodeKind.Output, "azure-logs-ingestion")
                ],
                [
                    new PipelineEdge("cloudtrail", "normalise"),
                    new PipelineEdge("guardduty", "normalise"),
                    new PipelineEdge("normalise", "detect"),
                    new PipelineEdge("detect", "sentinel")
                ],
                ["template", "aws"]),
            _ => throw new ArgumentException($"Unknown pipeline template '{templateId}'.")
        };
    }

    private static void ValidateNode(PipelineNode node, List<PipelineValidationIssue> issues)
    {
        // A model built in code can carry any integer cast to the enum; only declared kinds run.
        if (!Enum.IsDefined(node.Kind))
        {
            issues.Add(
                new PipelineValidationIssue(
                    "node-kind",
                    $"Node '{node.Id}' has undefined kind '{(int)node.Kind}'. Supported: {SupportedKinds}.",
                    node.Id));
        }

        if (string.IsNullOrWhiteSpace(node.Type) || node.Type.Length > 128 || node.Type.Any(char.IsControl) || HasUnpairedSurrogate(node.Type))
        {
            issues.Add(new PipelineValidationIssue("node-type", "Node type is required, must be <= 128 chars and cannot contain control or invalid surrogate characters.", node.Id));
        }
        else if (node.Kind == PipelineNodeKind.Source &&
            !AllowedSourceTypes.Contains(node.Type))
        {
            issues.Add(new PipelineValidationIssue("source-type", $"Unknown source type '{node.Type}'. Supported: {SupportedSourceTypes}.", node.Id));
        }
        else if (node.Kind == PipelineNodeKind.Output &&
            !AllowedOutputTypes.Contains(node.Type))
        {
            issues.Add(new PipelineValidationIssue("output-type", $"Unknown output type '{node.Type}'. Supported: {SupportedOutputTypes}.", node.Id));
        }

        if (node.Config is null)
        {
            return;
        }

        if (node.Config.Count > MaximumConfigEntriesPerNode)
        {
            issues.Add(new PipelineValidationIssue(
                "config-too-many",
                $"Node '{node.Id}' config cannot exceed {MaximumConfigEntriesPerNode} entries.",
                node.Id));
        }

        foreach ((string key, string value) in node.Config)
        {
            if (string.IsNullOrWhiteSpace(key) || key.Any(char.IsControl) || HasUnpairedSurrogate(key))
            {
                issues.Add(new PipelineValidationIssue(
                    "config-key-empty",
                    $"Node '{node.Id}' config keys must be non-empty and cannot contain control characters.",
                    node.Id));
                continue;
            }

            if (key.Length > MaximumConfigKeyLength)
            {
                issues.Add(new PipelineValidationIssue(
                    "config-key-too-long",
                    $"Config key on node '{node.Id}' exceeds {MaximumConfigKeyLength} characters.",
                    node.Id));
            }

            string normalized = string.Concat(key.Where(char.IsLetterOrDigit));
            bool looksLikeSecretKey = SecretKeys.Contains(normalized)
                || SecretKeyFragments.Any(fragment => normalized.Contains(fragment, StringComparison.OrdinalIgnoreCase));
            bool looksLikeSecretValue = value is not null && SecretValuePrefixes.Any(
                prefix => value.Contains(prefix, StringComparison.OrdinalIgnoreCase));
            string displayKey = SanitizeForMessage(key);
            if (looksLikeSecretKey || looksLikeSecretValue)
            {
                issues.Add(
                    new PipelineValidationIssue(
                        "secret-in-config",
                        $"Node config key '{displayKey}' looks like a secret and is not allowed.",
                        node.Id));
            }

            if (value is { Length: > 4_096 })
            {
                issues.Add(
                    new PipelineValidationIssue(
                        "config-too-large",
                        $"Config value for '{displayKey}' exceeds 4 KiB.",
                        node.Id));
            }

            if (value is not null && (value.Contains('\0') || HasUnpairedSurrogate(value)))
            {
                issues.Add(
                    new PipelineValidationIssue(
                        "config-invalid-value",
                        $"Config value for '{displayKey}' cannot contain NUL bytes or unpaired surrogates.",
                        node.Id));
            }
        }
    }

    internal static bool HasUnpairedSurrogate(string value)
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

    private static string SanitizeForMessage(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        if (value.Length <= MaximumConfigKeyLength && !value.Any(char.IsControl) && !HasUnpairedSurrogate(value))
        {
            return value;
        }

        System.Text.StringBuilder cleaned = new(Math.Min(value.Length, MaximumConfigKeyLength));
        for (int index = 0; index < value.Length && cleaned.Length < MaximumConfigKeyLength; index++)
        {
            char current = value[index];
            if (char.IsHighSurrogate(current))
            {
                if (index + 1 < value.Length && char.IsLowSurrogate(value[index + 1]))
                {
                    if (cleaned.Length + 2 > MaximumConfigKeyLength)
                    {
                        break;
                    }

                    cleaned.Append(current);
                    cleaned.Append(value[index + 1]);
                    index++;
                }
                else
                {
                    cleaned.Append('?');
                }
            }
            else if (char.IsLowSurrogate(current) || char.IsControl(current))
            {
                cleaned.Append('?');
            }
            else
            {
                cleaned.Append(current);
            }
        }

        if (value.Length > MaximumConfigKeyLength)
        {
            cleaned.Append("...");
        }

        return cleaned.ToString();
    }

    private static bool TryTopologicalSort(
        IReadOnlyList<PipelineNode> nodes,
        IReadOnlyList<PipelineEdge> edges,
        out List<string> order,
        out string? cycleNode)
    {
        Dictionary<string, List<string>> adjacency = nodes.ToDictionary(
            node => node.Id,
            _ => new List<string>(),
            StringComparer.Ordinal);
        Dictionary<string, int> indegree = nodes.ToDictionary(
            node => node.Id,
            _ => 0,
            StringComparer.Ordinal);

        foreach (PipelineEdge edge in edges)
        {
            adjacency[edge.From].Add(edge.To);
            indegree[edge.To]++;
        }

        Queue<string> queue = new(indegree.Where(pair => pair.Value == 0).Select(pair => pair.Key));
        order = [];
        while (queue.Count > 0)
        {
            string current = queue.Dequeue();
            order.Add(current);
            foreach (string next in adjacency[current])
            {
                indegree[next]--;
                if (indegree[next] == 0)
                {
                    queue.Enqueue(next);
                }
            }
        }

        if (order.Count != nodes.Count)
        {
            cycleNode = indegree.First(pair => pair.Value > 0).Key;
            return false;
        }

        cycleNode = null;
        return true;
    }
}
