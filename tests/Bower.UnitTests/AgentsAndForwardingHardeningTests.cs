using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Agent.Cloud;
using Bower.Agent.Cloud.Gcp;
using Bower.Agent.Cloud.Gcp.Auth;
using Bower.Agent.Docker;
using Bower.Forwarding;
using Bower.Output.Http;

namespace Bower.UnitTests;

public sealed class AgentsAndForwardingHardeningTests
{
    [Fact]
    public void CloudAndSidecarSettings_RejectControlCharsInUrls_AndAcceptExactLimitBomSecretFiles()
    {
        using TemporaryDirectory directory = new();

        // CloudAgentSettings rejects embedded control characters that Uri.TryCreate would otherwise normalise away.
        Assert.Throws<InvalidOperationException>(() => CloudAgentSettings.FromEnvironment(name => name switch
        {
            "BOWER_COLLECTOR_URL" => "https://collector.example.test/v1\t/events",
            "BOWER_AWS_SQS_QUEUE_URL" => "https://sqs.ap-southeast-2.amazonaws.com/123456789012/bower",
            _ => null
        }));

        Assert.Throws<InvalidOperationException>(() => CloudAgentSettings.FromEnvironment(name => name switch
        {
            "BOWER_AWS_SQS_QUEUE_URL" => "https://sqs.ap-southeast-2.amazonaws.com/123456789012/bow\r\ner",
            _ => null
        }));

        Assert.Throws<InvalidOperationException>(() => CloudAgentSettings.FromEnvironment(name => name switch
        {
            "BOWER_GCP_SUBSCRIPTION" => "projects/bower-prod/subscriptions/audit",
            "BOWER_GCP_PUBSUB_ENDPOINT" => "https://pubsub.googleapis.com/v1\r\n/sub",
            _ => null
        }));

        Assert.Throws<InvalidOperationException>(() => SidecarSettings.FromEnvironment(name => name switch
        {
            "BOWER_COLLECTOR_URL" => "https://collector.example.test/v1\r\n/events",
            _ => null
        }));

        // Exact 4096-byte secret token saved with a 3-byte UTF-8 BOM succeeds; 4097 bytes (with or without BOM) fails.
        string exactToken = new('t', 4096);
        string bomExactPath = Path.Combine(directory.Path, "exact-bom.token");
        File.WriteAllBytes(bomExactPath, [0xEF, 0xBB, 0xBF, .. Encoding.ASCII.GetBytes(exactToken)]);

        string tooLongNoBomPath = Path.Combine(directory.Path, "toolong.token");
        File.WriteAllBytes(tooLongNoBomPath, Encoding.ASCII.GetBytes(exactToken + "x"));

        string tooLongBomPath = Path.Combine(directory.Path, "toolong-bom.token");
        File.WriteAllBytes(tooLongBomPath, [0xEF, 0xBB, 0xBF, .. Encoding.ASCII.GetBytes(exactToken + "x")]);

        CloudAgentSettings cloudOk = CloudAgentSettings.FromEnvironment(name => name switch
        {
            "BOWER_COLLECTOR_URL" => "https://collector.example.test/",
            "BOWER_INGEST_TOKEN_FILE" => bomExactPath,
            "BOWER_AWS_SQS_QUEUE_URL" => "https://sqs.ap-southeast-2.amazonaws.com/123456789012/bower",
            _ => null
        });
        Assert.Equal(exactToken, cloudOk.IngestToken);

        Assert.Throws<InvalidOperationException>(() => CloudAgentSettings.FromEnvironment(name => name switch
        {
            "BOWER_COLLECTOR_URL" => "https://collector.example.test/",
            "BOWER_INGEST_TOKEN_FILE" => tooLongNoBomPath,
            "BOWER_AWS_SQS_QUEUE_URL" => "https://sqs.ap-southeast-2.amazonaws.com/123456789012/bower",
            _ => null
        }));

        Assert.Throws<InvalidOperationException>(() => CloudAgentSettings.FromEnvironment(name => name switch
        {
            "BOWER_COLLECTOR_URL" => "https://collector.example.test/",
            "BOWER_INGEST_TOKEN_FILE" => tooLongBomPath,
            "BOWER_AWS_SQS_QUEUE_URL" => "https://sqs.ap-southeast-2.amazonaws.com/123456789012/bower",
            _ => null
        }));

        SidecarSettings sidecarOk = SidecarSettings.FromEnvironment(name => name switch
        {
            "BOWER_COLLECTOR_URL" => "https://collector.example.test/",
            "BOWER_INGEST_TOKEN_FILE" => bomExactPath,
            _ => null
        });
        Assert.Equal(exactToken, sidecarOk.IngestToken);

        Assert.Throws<InvalidOperationException>(() => SidecarSettings.FromEnvironment(name => name switch
        {
            "BOWER_COLLECTOR_URL" => "https://collector.example.test/",
            "BOWER_INGEST_TOKEN_FILE" => tooLongNoBomPath,
            _ => null
        }));
    }

    [Fact]
    public async Task GoogleAuth_HandlesEscapedLoneSurrogates_ControlCharUrls_AndExactLimitBomFiles()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();

        // GoogleCredentialFile.Parse maps escaped lone surrogates to a sanitised error and preserves empty-file messaging.
        InvalidOperationException credSurrogateErr = Assert.Throws<InvalidOperationException>(() =>
            GoogleCredentialFile.Parse("""{"type":"\uD800"}"""u8));
        Assert.Contains("not valid credential JSON", credSurrogateErr.Message, StringComparison.Ordinal);

        InvalidOperationException credNullErr = Assert.Throws<InvalidOperationException>(() =>
            GoogleCredentialFile.Parse("null"u8));
        Assert.Contains("is empty", credNullErr.Message, StringComparison.Ordinal);

        // GoogleOAuth.Deserialize maps escaped lone surrogates to malformed JSON and preserves empty-response messaging.
        InvalidOperationException oauthSurrogateErr = Assert.Throws<InvalidOperationException>(() =>
            GoogleOAuth.Deserialize(
                """{"access_token":"\uD800","token_type":"Bearer","expires_in":3600}"""u8.ToArray(),
                GoogleAuthJsonContext.Default.OAuthTokenResponse,
                "STS"));
        Assert.Contains("malformed JSON", oauthSurrogateErr.Message, StringComparison.Ordinal);

        InvalidOperationException oauthNullErr = Assert.Throws<InvalidOperationException>(() =>
            GoogleOAuth.Deserialize(
                "null"u8.ToArray(),
                GoogleAuthJsonContext.Default.OAuthTokenResponse,
                "STS"));
        Assert.Contains("empty response", oauthNullErr.Message, StringComparison.Ordinal);

        // GoogleOAuth.RequireGoogleEndpoint rejects control characters.
        Assert.Throws<InvalidOperationException>(() =>
            GoogleOAuth.RequireGoogleEndpoint("https://sts.googleapis.com/v1/token\t", "token_url", GoogleOAuth.DefaultUniverseDomain));

        // GoogleAuthHttp preserves HTTP error status when error JSON contains escaped lone surrogates.
        foreach (string surrogateErrorBody in new[]
        {
            """{"error":"\uD800"}""",
            """{"error":{"status":"\uD800"}}"""
        })
        {
            using GoogleAuthHttp errorAuthHttp = new(
                new StaticJsonHandler(HttpStatusCode.OK, "{}"),
                new StaticJsonHandler(HttpStatusCode.BadRequest, surrogateErrorBody),
                disposeHandlers: true);
            using HttpRequestMessage req = new(HttpMethod.Post, "https://sts.googleapis.com/v1/token");
            HttpRequestException error = await Assert.ThrowsAsync<HttpRequestException>(() =>
                errorAuthHttp.SendAsync(req, "Google STS token exchange", GoogleAuthHttp.MaximumResponseBytes, ct));
            Assert.Equal(HttpStatusCode.BadRequest, error.StatusCode);
        }

        // ExternalAccountCredential rejects control characters in credential_source.url.
        using GoogleAuthHttp okAuthHttp = new(
            new StaticJsonHandler(HttpStatusCode.OK, "{}"),
            new StaticJsonHandler(HttpStatusCode.OK, """{"access_token":"synthetic-ok-token","token_type":"Bearer","expires_in":3600}"""),
            disposeHandlers: true);
        GoogleCredentialFile badUrlCred = GoogleCredentialFile.Parse(
            """
            {
              "type": "external_account",
              "audience": "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/p/providers/id",
              "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
              "token_url": "https://sts.googleapis.com/v1/token",
              "credential_source": { "url": "https://issuer.example.test/token\r\n" }
            }
            """u8);
        Assert.Throws<InvalidOperationException>(() => new ExternalAccountCredential(
            badUrlCred,
            ["https://www.googleapis.com/auth/pubsub"],
            okAuthHttp,
            _ => null,
            TimeProvider.System));

        // ExternalAccountCredential rejects escaped lone surrogates in JSON subject tokens without masking missing-field errors.
        string surrogateSubjectPath = Path.Combine(directory.Path, "surrogate-subject.json");
        File.WriteAllText(surrogateSubjectPath, """{"token":"\uD800"}""");
        ExternalAccountCredential surrogateCred = CreateFileExternalAccount(surrogateSubjectPath, jsonField: "token", okAuthHttp);
        InvalidOperationException subjectSurrogateErr = await Assert.ThrowsAsync<InvalidOperationException>(() => surrogateCred.FetchAsync(ct));
        Assert.Contains("not valid JSON", subjectSurrogateErr.Message, StringComparison.Ordinal);

        string missingFieldPath = Path.Combine(directory.Path, "missing-field.json");
        File.WriteAllText(missingFieldPath, """{"other":"value"}""");
        ExternalAccountCredential missingFieldCred = CreateFileExternalAccount(missingFieldPath, jsonField: "token", okAuthHttp);
        InvalidOperationException missingFieldErr = await Assert.ThrowsAsync<InvalidOperationException>(() => missingFieldCred.FetchAsync(ct));
        Assert.Contains("has no string field", missingFieldErr.Message, StringComparison.Ordinal);

        // ExternalAccountCredential accepts an exact-limit subject token file with UTF-8 BOM and rejects limit + 1 without BOM.
        string exactBomSubjectPath = Path.Combine(directory.Path, "exact-bom-subject.txt");
        byte[] exactSubjectBytes = Encoding.ASCII.GetBytes(new string('s', GoogleAuthHttp.MaximumSubjectTokenBytes));
        File.WriteAllBytes(exactBomSubjectPath, [0xEF, 0xBB, 0xBF, .. exactSubjectBytes]);
        ExternalAccountCredential exactSubjectCred = CreateFileExternalAccount(exactBomSubjectPath, jsonField: null, okAuthHttp);
        GoogleAccessToken fetched = await exactSubjectCred.FetchAsync(ct);
        Assert.Equal("synthetic-ok-token", fetched.Value);

        string overLimitSubjectPath = Path.Combine(directory.Path, "over-limit-subject.txt");
        File.WriteAllBytes(overLimitSubjectPath, [.. exactSubjectBytes, (byte)'x']);
        ExternalAccountCredential overLimitSubjectCred = CreateFileExternalAccount(overLimitSubjectPath, jsonField: null, okAuthHttp);
        InvalidOperationException overLimitErr = await Assert.ThrowsAsync<InvalidOperationException>(() => overLimitSubjectCred.FetchAsync(ct));
        Assert.Contains("exceeds", overLimitErr.Message, StringComparison.Ordinal);

        // AwsSubjectTokenSource rejects control characters in metadata and verification URLs.
        Assert.Throws<InvalidOperationException>(() => new AwsSubjectTokenSource(
            new CredentialSource
            {
                EnvironmentId = "aws1",
                RegionUrl = "http://169.254.169.254/latest/meta-data/placement/availability-zone\t",
                RegionalCredVerificationUrl = "https://sts.{region}.amazonaws.com?Action=GetCallerIdentity&Version=2011-06-15"
            },
            "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/p/providers/id",
            okAuthHttp,
            _ => null,
            TimeProvider.System));

        AwsSubjectTokenSource badVerificationSource = new(
            new CredentialSource
            {
                EnvironmentId = "aws1",
                RegionalCredVerificationUrl = "https://sts.{region}.amazonaws.com/?Action=GetCallerIdentity\t"
            },
            "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/p/providers/id",
            okAuthHttp,
            name => name switch
            {
                "AWS_REGION" => "ap-southeast-2",
                "AWS_ACCESS_KEY_ID" => "AKIASYNT000000000001",
                "AWS_SECRET_ACCESS_KEY" => "synthetic-secret-key-value",
                _ => null
            },
            TimeProvider.System);
        await Assert.ThrowsAsync<InvalidOperationException>(() => badVerificationSource.GetAsync(ct));

        // MetadataServerCredential rejects embedded control characters in GCE_METADATA_HOST.
        Assert.Throws<InvalidOperationException>(() =>
            MetadataServerCredential.Root(name => name == "GCE_METADATA_HOST" ? "127.0.0.1:80\r\n80" : null));

        // GoogleAccessTokenSource.FromFile accepts an exact 64 KiB ADC file with UTF-8 BOM and rejects 64 KiB + 1 without BOM.
        string validSubjectForAdc = Path.Combine(directory.Path, "adc-subject.txt");
        File.WriteAllText(validSubjectForAdc, "synthetic-subject-token");
        string adcCore = $$$"""
            {
              "type": "external_account",
              "audience": "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/p/providers/id",
              "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
              "token_url": "https://sts.googleapis.com/v1/token",
              "credential_source": { "file": {{{JsonSerializer.Serialize(validSubjectForAdc)}}} }
            }
            """;
        byte[] adcCoreBytes = Encoding.UTF8.GetBytes(adcCore);
        int padding = GoogleCredentialFile.MaximumBytes - adcCoreBytes.Length;
        Assert.True(padding > 0);
        byte[] exactAdcBytes = [.. adcCoreBytes, .. Encoding.ASCII.GetBytes(new string(' ', padding))];
        Assert.Equal(GoogleCredentialFile.MaximumBytes, exactAdcBytes.Length);

        string exactBomAdcPath = Path.Combine(directory.Path, "exact-bom-adc.json");
        File.WriteAllBytes(exactBomAdcPath, [0xEF, 0xBB, 0xBF, .. exactAdcBytes]);

        string overLimitAdcPath = Path.Combine(directory.Path, "over-limit-adc.json");
        File.WriteAllBytes(overLimitAdcPath, [.. exactAdcBytes, (byte)' ']);

        using GoogleAccessTokenSource tokenSource = new(
            allowServiceAccountKey: false,
            _ => null,
            new GoogleAuthHttp(
                new StaticJsonHandler(HttpStatusCode.OK, "{}"),
                new StaticJsonHandler(HttpStatusCode.OK, "{}"),
                disposeHandlers: true),
            TimeProvider.System);
        IGoogleCredential loaded = tokenSource.FromFile(exactBomAdcPath, "test-adc");
        Assert.Contains("external_account", loaded.Kind, StringComparison.Ordinal);

        InvalidOperationException adcOverLimitErr = Assert.Throws<InvalidOperationException>(() =>
            tokenSource.FromFile(overLimitAdcPath, "test-adc"));
        Assert.Contains("exceeds", adcOverLimitErr.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task PubSubMessageSource_WrapsEscapedLoneSurrogatesAsJsonException()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using HttpClient http = new(new StaticJsonHandler(
            HttpStatusCode.OK,
            """{"receivedMessages":[{"ackId":"\uD800","deliveryAttempt":1,"message":{"messageId":"m1","data":"e30="}}]}"""))
        {
            BaseAddress = new Uri("https://pubsub.googleapis.com/")
        };
        PubSubMessageSource source = new(
            http,
            new StaticGoogleTokenSource("synthetic-gcp-token"),
            "projects/bower-prod/subscriptions/audit");

        await Assert.ThrowsAsync<JsonException>(() => source.ReceiveAsync(1, ct));
    }

    [Fact]
    public async Task CollectorClient_RelayOutput_AndHttpOutput_HandleEscapedLoneSurrogatesSafely()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        DateTimeOffset now = new(2026, 12, 27, 12, 0, 0, TimeSpan.Zero);

        // CollectorClient returns InvalidReceipt for escaped lone surrogates in receipts or outbound events.
        foreach (string receiptJson in new[]
        {
            """{"eventId":"\uD800","decision":"accept","queued":true}""",
            """{"eventId":"evt-1","decision":"accept","\uD800":true,"queued":true}"""
        })
        {
            using HttpClient receiptHttp = new(new StaticJsonHandler(HttpStatusCode.Accepted, receiptJson))
            {
                BaseAddress = new Uri("https://collector.example.test/")
            };
            CollectorClient client = new(receiptHttp, "synthetic-token");
            Assert.Equal(SendOutcome.InvalidReceipt, await client.SendAsync("""{"eventId":"evt-1"}""", ct));
        }

        using (HttpClient validReceiptHttp = new(new StaticJsonHandler(
            HttpStatusCode.Accepted,
            """{"eventId":"evt-1","decision":"accept","queued":true}"""))
        {
            BaseAddress = new Uri("https://collector.example.test/")
        })
        {
            CollectorClient client = new(validReceiptHttp, "synthetic-token");
            Assert.Equal(SendOutcome.InvalidReceipt, await client.SendAsync("""{"eventId":"\uD800"}""", ct));
        }

        // CollectorClient.IsReachableAsync returns false on escaped lone surrogates in /health/intake.
        using (HttpClient healthHttp = new(new StaticJsonHandler(HttpStatusCode.OK, """{"status":"\uD800"}"""))
        {
            BaseAddress = new Uri("https://collector.example.test/")
        })
        {
            CollectorClient client = new(healthHttp, "synthetic-token");
            Assert.False(await client.IsReachableAsync(ct));
        }

        // Misconfigured HttpClient without BaseAddress still surfaces InvalidOperationException instead of masking it.
        using (HttpClient noBaseHttp = new(new StaticJsonHandler(HttpStatusCode.Accepted, "{}")))
        {
            CollectorClient client = new(noBaseHttp, "synthetic-token");
            await Assert.ThrowsAsync<InvalidOperationException>(() => client.SendAsync("""{"eventId":"evt-1"}""", ct));
        }

        // RelayOutput treats escaped lone surrogates in relay responses as destination-relay-response-invalid.
        using (HttpClient relayHttp = new(new StaticJsonHandler(
            HttpStatusCode.OK,
            """{"schemaVersion":1,"relayId":"\uD800","ledger":{"sequence":1,"hash":"h"},"results":[{"eventId":"evt-1","status":"accepted"}]}"""))
        {
            BaseAddress = new Uri("https://relay.example.test/")
        })
        {
            using RelayOutput output = new(relayHttp, "edge-01");
            DeliveryResult result = await output.DeliverAsync(
                [new QueuedEvent("evt-1", "fp-1", """{"eventId":"evt-1"}""", now)],
                ct);
            Assert.Empty(result.AcknowledgedEventIds);
            DeliveryFailure failure = Assert.Single(result.Failures);
            Assert.Equal("destination-relay-response-invalid", failure.Code);
            Assert.True(failure.IsRetryable);
        }

        // HttpOutput.ReadHecCode returns null safely when TryGetProperty visits a property name with an escaped lone surrogate.
        Assert.Null(HttpOutput.ReadHecCode("""{"\uD800":1}"""u8.ToArray()));
        Assert.Null(HttpOutput.ReadHecCode("""{"code":0,"\uD800":1}"""u8.ToArray()));
    }

    private static ExternalAccountCredential CreateFileExternalAccount(string path, string? jsonField, GoogleAuthHttp authHttp)
    {
        string formatBlock = jsonField is null
            ? string.Empty
            : $$$""", "format": { "type": "json", "subject_token_field_name": {{{JsonSerializer.Serialize(jsonField)}}} }""";
        GoogleCredentialFile credFile = GoogleCredentialFile.Parse(Encoding.UTF8.GetBytes($$$"""
            {
              "type": "external_account",
              "audience": "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/p/providers/id",
              "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
              "token_url": "https://sts.googleapis.com/v1/token",
              "credential_source": { "file": {{{JsonSerializer.Serialize(path)}}}{{{formatBlock}}} }
            }
            """));
        return new ExternalAccountCredential(
            credFile,
            ["https://www.googleapis.com/auth/pubsub"],
            authHttp,
            _ => null,
            TimeProvider.System);
    }

    private sealed class StaticGoogleTokenSource(string token) : IGoogleAccessTokenSource
    {
        public Task<string> GetAccessTokenAsync(CancellationToken cancellationToken) => Task.FromResult(token);
    }

    private sealed class StaticJsonHandler(HttpStatusCode statusCode, string json) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            HttpResponseMessage response = new(statusCode)
            {
                Content = new ByteArrayContent(Encoding.UTF8.GetBytes(json))
            };
            response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            return Task.FromResult(response);
        }
    }
}
