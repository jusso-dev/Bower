using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.Pipeline;
using Bower.Pipeline.Transforms;
using Bower.PolicyEngine;
using Bower.Source.Docker;
using Bower.Source.File;
using Bower.Source.MicrosoftCloud;
using Bower.Source.SqlServer;
using Bower.Source.Syslog;
using Bower.Source.WindowsEventLog;

namespace Bower.UnitTests;

public sealed class SourcePipelineAndPolicyHardeningTests
{
    [Fact]
    public void WecRuntimeStatusParser_ParsesUnsigned32BitHResultAndIpv6MachineNames()
    {
        DateTimeOffset now = new(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        const string output = """
            Subscription: bower-security-logon
                    RunTimeStatus: Active
                    LastError: 0
                    EventSources:
                            2001:db8::10
                                    RunTimeStatus: Active
                                    LastError: 0
                                    LastHeartbeatTime: 2026-12-20T11:59:00.000Z
                            dmz03.corp.example
                                    RunTimeStatus: Error
                                    LastError: 2150859027
                                    LastHeartbeatTime: 2026-12-20T11:45:00.000Z
                            abcd:efab:cafe:babe:1:2:3:4
                                    RunTimeStatus: Inactive
                                    LastError: 0
            """;

        WecSubscriptionRuntimeStatus parsed = WecRuntimeStatusParser.Parse("bower-security-logon", output, now);

        Assert.Equal(1, parsed.ActiveClients);
        Assert.Equal(1, parsed.InactiveClients);
        Assert.Equal(1, parsed.ErrorClients);
        Assert.Equal(3, parsed.Sources.Count);
        Assert.Equal("2001:db8::10", parsed.Sources[0].Machine);
        Assert.Equal("active", parsed.Sources[0].State);
        Assert.Equal("dmz03.corp.example", parsed.Sources[1].Machine);
        Assert.Equal(2150859027L, parsed.Sources[1].LastErrorCode);
        Assert.Equal("abcd:efab:cafe:babe:1:2:3:4", parsed.Sources[2].Machine);
        Assert.Equal("inactive", parsed.Sources[2].State);
    }

    [Fact]
    public void WecDoctorEvaluator_StillChecksCertificateOnNon5986PortAndPrefersPort5986()
    {
        DateTimeOffset now = new(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        WecHostSnapshot snapshot = new(
            IsWindows: true,
            ServiceState: "Running",
            Subscriptions: [],
            Channel: new WecChannelSnapshot("ForwardedEvents", true, true, 2L * 1024 * 1024 * 1024, 100L * 1024 * 1024),
            WinRmHttps: new WecWinRmListenerSnapshot(true, 5987, "ABCD", true, now.AddDays(-5)));

        IReadOnlyList<WecDoctorFinding> findings = WecDoctorEvaluator.Evaluate(snapshot, now);
        Assert.Contains(findings, f => f.Status == "WARN" && f.Detail.Contains("port 5987", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Status == "FAIL" && f.Detail.Contains("expired", StringComparison.Ordinal));

        (bool hasHttps, int? port, string? thumbprint) = WecDoctorEvaluator.ParseWinRmListeners("""
            Listener
                Transport = HTTPS
                Port = 5986
                Enabled = true
                CertificateThumbprint = 1111

            Listener
                Transport = HTTPS
                Port = 5987
                Enabled = true
                CertificateThumbprint = 2222
            """);
        Assert.True(hasHttps);
        Assert.Equal(5986, port);
        Assert.Equal("1111", thumbprint);
    }

    [Fact]
    public async Task WindowsEventLogSource_SubSecondSilenceBoundaryAgreesBetweenHealthAndSnapshot()
    {
        DateTimeOffset start = new(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        FakeClock clock = new(start);
        WindowsEventLogSourceConfiguration config = new(
            ApiVersion: "bower.security/v1",
            Kind: "WindowsEventLogSource",
            Subscriptions:
            [
                new WindowsEventSubscriptionOptions(
                    Id: "sub-1",
                    Channel: "ForwardedEvents",
                    EventIds: [4625],
                    Pack: "windows-security-logon",
                    Parser: 0,
                    MaxSilentSeconds: 60)
            ]);

        await using WindowsEventLogSource source = new(
            config,
            new NoopWindowsSink(),
            new InMemoryCursorStore(),
            new EmptyChannelFactory(),
            clock);

        // At exactly 60.0 s: not silent yet.
        clock.Advance(TimeSpan.FromSeconds(60));
        Assert.False(source.HasSilentSubscriptions());
        Assert.False(source.Snapshot()[0].IsSilent);

        // At 60.5 s: both health check and status snapshot agree it is silent.
        clock.Advance(TimeSpan.FromMilliseconds(500));
        Assert.True(source.HasSilentSubscriptions());
        Assert.True(source.Snapshot()[0].IsSilent);
    }

    [Fact]
    public void DockerLogEventMapper_HandlesDuplicateSemanticKeysAndRejectsBareIntegerIp()
    {
        DockerLogEventMapper mapper = new(new DockerMapperOptions { SidecarId = "sidecar-1" });
        DockerContainer container = new(
            new string('a', 64),
            "app-1",
            "example/app:1",
            "/var/lib/docker/containers/aaa",
            new Dictionary<string, string>(StringComparer.Ordinal));
        DateTimeOffset now = new(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);

        DockerLogRecord dupJsonRecord = new(
            """{"schemaVersion":"1.0.0","eventType":"authentication_failure","eventId":"e1","eventId":"e2"}""",
            "stdout", now, "fp", 0, 90, "fid");
        DockerMappedEvent dupResult = mapper.Map(container, dupJsonRecord, now);
        Assert.Equal(DockerMappingKind.Unrecognised, dupResult.Kind);

        DockerLogRecord integerIpRecord = new(
            "Failed password for alice from 12345 port 22 ssh2",
            "stderr", now, "fp", 100, 150, "fid");
        DockerMappedEvent ipResult = mapper.Map(container, integerIpRecord, now);
        Assert.Equal(DockerMappingKind.RecognisedSignal, ipResult.Kind);
        using JsonDocument mappedDoc = JsonDocument.Parse(ipResult.Json!);
        Assert.False(mappedDoc.RootElement.TryGetProperty("source", out JsonElement sourceElement)
            && sourceElement.ValueKind != JsonValueKind.Null);
    }

    [Fact]
    public void SyslogRecord_DeduplicatesRepeatedStructuredDataParameters()
    {
        DateTimeOffset now = new(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        SyslogMessage message = new(
            SyslogFormat.Rfc5424,
            Facility: 4,
            Severity: 5,
            Timestamp: now,
            Hostname: "host01",
            AppName: "sshd",
            ProcId: "123",
            MessageId: null,
            StructuredData:
            [
                new SyslogStructuredElement("meta@32473", [new("user", "first"), new("user", "second")])
            ],
            Message: "Failed password");

        string json = SyslogRecord.Build(message, Encoding.UTF8.GetBytes("frame"), "listener-1", "tls", "198.51.100.1", now);
        using JsonDocument doc = JsonDocument.Parse(json);
        Assert.Equal("first", doc.RootElement.GetProperty("sd.meta@32473.user").GetString());
        Assert.Equal(1, doc.RootElement.EnumerateObject().Count(p => p.Name == "sd.meta@32473.user"));
    }

    [Fact]
    public void PipelineValidator_AcceptsExpandedSourcesAndRejectsDuplicateEdgesTooManyEdgesAndSecretValues()
    {
        TelemetryPipeline validSources = new(
            "multi-source",
            "Multi Source",
            "1.0.0",
            "Expanded source types",
            [
                new PipelineNode("s1", PipelineNodeKind.Source, "syslog"),
                new PipelineNode("s2", PipelineNodeKind.Source, "windows-eventlog"),
                new PipelineNode("s3", PipelineNodeKind.Source, "docker"),
                new PipelineNode("s4", PipelineNodeKind.Source, "microsoft-cloud"),
                new PipelineNode("s5", PipelineNodeKind.Source, "gcp-audit"),
                new PipelineNode("s6", PipelineNodeKind.Source, "gcp-scc"),
                new PipelineNode("out", PipelineNodeKind.Output, "azure-logs-ingestion")
            ],
            [
                new PipelineEdge("s1", "out"),
                new PipelineEdge("s2", "out"),
                new PipelineEdge("s3", "out"),
                new PipelineEdge("s4", "out"),
                new PipelineEdge("s5", "out"),
                new PipelineEdge("s6", "out")
            ]);
        Assert.True(PipelineValidator.Validate(validSources).IsValid);

        TelemetryPipeline duplicateAndSecret = new(
            "bad-edges",
            "Bad Edges",
            "1.0.0",
            "Duplicates and secret values",
            [
                new PipelineNode("s1", PipelineNodeKind.Source, "syslog",
                    new Dictionary<string, string> { ["header"] = "Bearer synthetic-secret-value" }),
                new PipelineNode("out", PipelineNodeKind.Output, "http")
            ],
            [
                new PipelineEdge("s1", "out"),
                new PipelineEdge("s1", "out")
            ]);
        PipelineValidationResult result = PipelineValidator.Validate(duplicateAndSecret);
        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, i => i.Code == "edge-duplicate");
        Assert.Contains(result.Issues, i => i.Code == "secret-in-config");
    }

    [Fact]
    public void CustomLogParser_And_PipelineDocument_HandleNullEntriesWithoutCrashing()
    {
        CustomLogParserConfiguration nullSourceName = new(
            "1.0",
            CustomLogFormat.Json,
            [new CustomLogField(null!, CustomLogValueType.Text, null, null, false)]);
        IReadOnlyList<string> nullNameIssues = CustomLogParser.ValidateConfiguration(nullSourceName);
        Assert.Contains(nullNameIssues, issue => issue.Contains("Invalid source field name", StringComparison.Ordinal));

        CustomLogParserConfiguration regexWithNullField = new(
            "1.0",
            CustomLogFormat.Regex,
            [null!, new CustomLogField("status", CustomLogValueType.WholeNumber, null, null, false)],
            Pattern: "^(?<status>\\d{3})$");
        CustomLogPreviewResult preview = CustomLogParser.Preview(regexWithNullField, "200");
        Assert.False(preview.IsValid);
        Assert.Contains(preview.Issues, issue => issue.Contains("unsupported", StringComparison.OrdinalIgnoreCase));

        TelemetryPipeline nullCollections = new("p1", "P1", "1.0.0", "desc", null!, null!);
        string yaml = PipelineDocument.ToYaml(nullCollections);
        Assert.Contains("id: p1", yaml, StringComparison.Ordinal);

        TelemetryPipeline nullNode = new("p2", "P2", "1.0.0", "desc", [null!], []);
        Assert.Throws<ArgumentException>(() => PipelineDocument.ToYaml(nullNode));
    }

    [Fact]
    public void TransformProgram_EnforcesNestedContainerBoundsAndStreamingOutputSizeCap()
    {
        TransformProgram passthrough = TransformProgram.Compile(
            new TransformDefinition([".kept = .ok"], null, []));
        DateTimeOffset now = new(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);

        // Nested array exceeding TransformLimits.MaximumArrayLength (256) fails with InputInvalid.
        string bigArrayJson = "{\"ok\":\"yes\",\"arr\":[" + string.Join(',', Enumerable.Repeat("1", TransformLimits.MaximumArrayLength + 1)) + "]}";
        Assert.Equal(TransformErrorCodes.InputInvalid,
            Assert.Throws<TransformException>(() => passthrough.Execute(bigArrayJson, now)).Code);

        // Nested object exceeding TransformLimits.MaximumRecordFields (128) fails with InputInvalid.
        string bigNestedObj = "{\"ok\":\"yes\",\"nested\":{" +
            string.Join(',', Enumerable.Range(0, TransformLimits.MaximumRecordFields + 1).Select(i => $"\"k{i}\":1")) + "}}";
        Assert.Equal(TransformErrorCodes.InputInvalid,
            Assert.Throws<TransformException>(() => passthrough.Execute(bigNestedObj, now)).Code);

        // Expanding fields beyond TransformLimits.MaximumOutputLength fails with SizeExceeded.
        TransformProgram expander = TransformProgram.Compile(
            new TransformDefinition([".a = .big", ".b = .big", ".c = .big"], null, []));
        string bigFieldInput = "{\"big\":\"" + new string('x', 24_000) + "\"}";
        Assert.Equal(TransformErrorCodes.SizeExceeded,
            Assert.Throws<TransformException>(() => expander.Execute(bigFieldInput, now)).Code);
    }

    [Fact]
    public void PolicyLoaderAndEvaluator_RejectDuplicateIdsAndReadExtendedEnvelopeFields()
    {
        LoadedPolicy p1 = TestEvents.AuthenticationPolicy();
        Assert.Throws<InvalidDataException>(() => PolicyLoader.ValidateSet([p1, p1]));

        LoadedPolicy extendedPolicy = p1 with
        {
            Policy = p1.Policy with
            {
                Requirements = new PolicyRequirements
                {
                    RequiredFields =
                    [
                        "eventSeverity",
                        "application.version",
                        "application.instance",
                        "actor.displayName",
                        "actor.role",
                        "source.hostname",
                        "source.port",
                        "request.sessionId",
                        "request.method",
                        "request.path",
                        "request.statusCode"
                    ]
                }
            }
        };

        DeterministicPolicyEvaluator evaluator = new([extendedPolicy]);
        SecurityEventEnvelope complete = TestEvents.AuthenticationFailure(TestEvents.Now) with
        {
            Application = new ApplicationContext { Name = "portal", Environment = "prod", Version = "2.1.0", Instance = "web-01" },
            Actor = new ActorContext { Username = "alice", DisplayName = "Alice", Role = "admin" },
            Source = new SourceContext { IpAddress = "198.51.100.1", Hostname = "edge-01", Port = 443 },
            Request = new RequestContext
            {
                CorrelationId = "corr-1",
                SessionId = "sess-1",
                Method = "POST",
                Path = "/login",
                StatusCode = 401
            }
        };

        PolicyDecision decision = evaluator.Evaluate(complete);
        Assert.Equal(DecisionAction.Accept, decision.Action);

        SecurityEventEnvelope missingMethod = complete with { Request = complete.Request! with { Method = null } };
        PolicyDecision missingDecision = evaluator.Evaluate(missingMethod);
        Assert.Equal(DecisionAction.Quarantine, missingDecision.Action);
        Assert.Contains(missingDecision.Reasons, r => r.Contains("request.method", StringComparison.Ordinal));

        Assert.Throws<ArgumentNullException>(() => new DeterministicPolicyEvaluator(null!));

        const string badSuppressionYaml = """
            apiVersion: bower.security/v1
            kind: TelemetryPolicy
            metadata:
              id: BWR-POL-SUPP-BAD
              version: 1.0.0
            match:
              eventCategories: [authentication]
              eventTypes: [authentication_failure]
            requirements:
              requiredFields: [actor.username]
            decision:
              action: accept
              minimumValueScore: 50
            suppression:
              keyFields: ["labels.   "]
              windowSeconds: 60
              allowPerWindow: 5
            """;
        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(badSuppressionYaml, "bad-supp.yaml"));

        string controlSuppressionYaml = badSuppressionYaml.Replace("labels.   ", "labels.a\\nb", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(controlSuppressionYaml, "ctrl-supp.yaml"));

        SqlServerSourceAdapter sqlAdapter = new(
            new SqlServerSourceOptions
            {
                SourceId = "sql-bom-test",
                ConnectionString = "Server=localhost;Database=AuditDb;ApplicationIntent=ReadOnly;Encrypt=True;",
                Table = "SecurityAudit"
            },
            new InMemoryCursorStore());
        SqlServerSourceCursor cursor = sqlAdapter.DeserializeCursor(
            "\uFEFF{\"schemaVersion\":3,\"kind\":0,\"sequence\":42,\"eventTime\":\"2026-12-27T00:00:00Z\"}");
        Assert.Equal(42, cursor.Sequence);
    }

    [Fact]
    public async Task WindowsEventLogFileAndMicrosoftCloud_HardenBomBoundsControlCharsAndBearerWhitespace()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // WindowsEventLogSourceConfigurationLoader: BOM accepted, null/oversized/control-char pack rejected.
        const string validWindowsConfig = """
            {"apiVersion":"bower.security/v1","kind":"WindowsEventLogSource","subscriptions":[{"id":"sec-1","channel":"Security","eventIds":[4625],"pack":"windows-security-logon","parser":0}]}
            """;
        WindowsEventLogSourceConfiguration fromBom = WindowsEventLogSourceConfigurationLoader.Parse("\uFEFF" + validWindowsConfig);
        Assert.Single(fromBom.Subscriptions);
        Assert.Throws<ArgumentNullException>(() => WindowsEventLogSourceConfigurationLoader.Parse(null!));
        Assert.Throws<ArgumentException>(() => WindowsEventLogSourceConfigurationLoader.LoadFile("   "));
        Assert.Throws<InvalidDataException>(() => WindowsEventLogSourceConfigurationLoader.Parse(new string(' ', 262_145)));
        Assert.Throws<InvalidDataException>(() => WindowsEventLogSourceConfigurationLoader.Parse(
            validWindowsConfig.Replace("windows-security-logon", "windows\\nsecurity", StringComparison.Ordinal)));

        // WindowsEventBookmark: BOM accepted, null rejected.
        WindowsEventBookmark bookmark = WindowsEventBookmark.Deserialize(
            "\uFEFF{\"schemaVersion\":2,\"channel\":\"Security\",\"recordId\":99}",
            "Security");
        Assert.Equal(99, bookmark.RecordId);
        Assert.Throws<ArgumentNullException>(() => WindowsEventBookmark.Deserialize(null!, "Security"));

        // FileTailSourceConfigurationLoader: rejects control characters in route.pack.
        string root = Path.Combine(Path.GetTempPath(), "bower-file-root");
        string file = Path.Combine(root, "auth.log");
        string badFileConfig = JsonSerializer.Serialize(new
        {
            apiVersion = "bower.security/v1",
            kind = "FileTailSource",
            allowedRoots = new[] { root },
            inputs = new[]
            {
                new
                {
                    id = "auth-1",
                    path = file,
                    route = new { pack = "bad\npack", parser = 0 }
                }
            }
        });
        Assert.Throws<InvalidDataException>(() => FileTailSourceConfigurationLoader.Parse(badFileConfig));

        // MicrosoftCloudCursor: handles UTF-8 BOM and returns null for BOM-only whitespace.
        string serializedCursor = new MicrosoftCloudCursor(
            MicrosoftCloudCursor.CurrentSchemaVersion,
            MicrosoftCloudKinds.IntuneAudit,
            Committed: TestEvents.Now).Serialize();
        MicrosoftCloudCursor? parsedCursor = MicrosoftCloudCursor.Deserialize("\uFEFF" + serializedCursor, MicrosoftCloudKinds.IntuneAudit);
        Assert.NotNull(parsedCursor);
        Assert.Equal(TestEvents.Now, parsedCursor!.Committed);
        Assert.Null(MicrosoftCloudCursor.Deserialize("\uFEFF   ", MicrosoftCloudKinds.IntuneAudit));

        // MicrosoftCloudHttp: rejects bearer token containing embedded whitespace as Unauthorised.
        using HttpClient httpClient = new(new NeverCalledHandler());
        MicrosoftCloudHttp cloudHttp = new(
            httpClient,
            new FixedMicrosoftCloudTokenProvider("token with space"),
            TimeProvider.System);
        MicrosoftCloudInputOptions input = new(
            "intune-1",
            MicrosoftCloudKinds.IntuneAudit,
            "11111111-1111-1111-1111-111111111111",
            new MicrosoftCloudRoute("microsoft-intune", 0));
        MicrosoftCloudException authFailure = await Assert.ThrowsAsync<MicrosoftCloudException>(() =>
            cloudHttp.SendAsync(
                HttpMethod.Get,
                new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents"),
                input,
                "https://graph.microsoft.com/.default",
                "graph.microsoft.com",
                ct));
        Assert.Equal(MicrosoftCloudFailures.Unauthorised, authFailure.Code);
    }

    private sealed class FixedMicrosoftCloudTokenProvider(string token) : IMicrosoftCloudTokenProvider
    {
        public ValueTask<string> GetTokenAsync(MicrosoftCloudInputOptions input, string scope, bool forceRefresh, CancellationToken cancellationToken) =>
            ValueTask.FromResult(token);
    }

    private sealed class NeverCalledHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("HTTP handler must not be invoked when token validation fails.");
    }

    private sealed class NoopWindowsSink : IWindowsEventSink
    {
        public ValueTask<WindowsEventSubmitOutcome> SubmitAsync(WindowsEventSubscriptionOptions subscription, string record, CancellationToken cancellationToken) =>
            ValueTask.FromResult(WindowsEventSubmitOutcome.Queued);
    }

    private sealed class InMemoryCursorStore : ISourceCursorStore
    {
        public Task<SourceCursorSnapshot?> ReadAsync(string sourceId, CancellationToken cancellationToken = default) =>
            Task.FromResult<SourceCursorSnapshot?>(null);

        public Task<bool> TryAdvanceAsync(string sourceId, long expectedVersion, string value, DateTimeOffset updatedAt, CancellationToken cancellationToken = default) =>
            Task.FromResult(true);
    }

    private sealed class EmptyChannelFactory : IWindowsEventChannelFactory
    {
        public IWindowsEventChannel Open(string channel) => new EmptyChannel();

        private sealed class EmptyChannel : IWindowsEventChannel
        {
            public WindowsChannelRange GetRange() => new(0, 0);
            public IReadOnlyList<WindowsRawEvent> Read(WindowsEventQuery query, int maximum, bool includeMessage, CancellationToken cancellationToken) => [];
            public void Dispose() { }
        }
    }
}
