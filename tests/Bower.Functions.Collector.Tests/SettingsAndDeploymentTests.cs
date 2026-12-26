using System.Text.Json;
using Azure.Identity;
using Bower.Packs;

namespace Bower.Functions.Collector.Tests;

public sealed class SettingsAndDeploymentTests
{
    private static Dictionary<string, string?> Environment() => new(StringComparer.Ordinal)
    {
        ["BOWER_ENTRA_TENANT_ID"] = TestEntra.Tenant,
        ["BOWER_ENTRA_AUDIENCE"] = TestEntra.Audience,
        ["BOWER_DCE_ENDPOINT"] = "https://example.ingest.monitor.azure.com",
        ["BOWER_DCR_ID"] = "dcr-00000000000000000000000000000000",
        ["WEBSITE_SITE_NAME"] = "bower-fn-test"
    };

    private static FunctionSettings Read(Dictionary<string, string?> values) =>
        FunctionSettings.FromEnvironment(name => values.GetValueOrDefault(name));

    [Fact]
    public void Defaults_are_production_managed_identity_and_packaged_policies()
    {
        FunctionSettings settings = Read(Environment());

        Assert.False(settings.IsDevelopment);
        Assert.False(settings.DevelopmentAuthentication);
        Assert.Equal("oid", settings.ProducerClaim);
        Assert.Equal(FunctionCredentialMode.ManagedIdentity, settings.AzureCredential);
        Assert.Null(settings.AzureClientId);
        Assert.Equal("azure-function:bower-fn-test", settings.CollectorId);
        Assert.Equal(Path.Combine(AppContext.BaseDirectory, "policies", "default"), settings.PolicySources.PolicyDirectory);
        Assert.Equal(TimeSpan.FromSeconds(30), settings.DeliveryTimeout);
        Assert.StartsWith("sha256:", settings.ConfigurationHash(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("BOWER_ENTRA_TENANT_ID", null)]
    [InlineData("BOWER_ENTRA_TENANT_ID", "common")]
    [InlineData("BOWER_ENTRA_TENANT_ID", "00000000-0000-0000-0000-000000000000")]
    [InlineData("BOWER_ENTRA_AUDIENCE", null)]
    [InlineData("BOWER_ENTRA_AUDIENCE", "*")]
    [InlineData("BOWER_DCE_ENDPOINT", null)]
    [InlineData("BOWER_DCE_ENDPOINT", "http://example.ingest.monitor.azure.com")]
    [InlineData("BOWER_DCE_ENDPOINT", "https://example.ingest.monitor.azure.com/extra")]
    [InlineData("BOWER_DCE_ENDPOINT", "https://example.ingest.monitor.azure.com?sig=abc")]
    [InlineData("BOWER_DCE_ENDPOINT", "https://example.ingest.monitor.azure.com#frag")]
    [InlineData("BOWER_DCR_ID", null)]
    [InlineData("BOWER_DCR_ID", "not-a-dcr")]
    [InlineData("BOWER_DCR_ID", "dcr-")]
    [InlineData("BOWER_DCR_ID", "dcr-bad!id")]
    [InlineData("BOWER_STREAM_NAME", "Microsoft-Syslog")]
    [InlineData("BOWER_STREAM_NAME", "Custom-Bad Stream")]
    [InlineData("BOWER_PRODUCER_CLAIM", "sub")]
    [InlineData("BOWER_DEVELOPMENT_AUTH", "true")]
    [InlineData("BOWER_DEVELOPMENT_AUTH", "yes")]
    [InlineData("BOWER_SERVICEBUS_CONNECTION", "Endpoint=sb://x.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=secret")]
    [InlineData("BOWER_AZURE_CREDENTIAL", "azure-cli")]
    [InlineData("BOWER_AZURE_CREDENTIAL", "environment")]
    [InlineData("BOWER_AZURE_CREDENTIAL", "client-secret")]
    [InlineData("BOWER_AZURE_CLIENT_ID", "not-a-guid")]
    [InlineData("BOWER_DELIVERY_TIMEOUT_SECONDS", "1")]
    [InlineData("BOWER_DELIVERY_TIMEOUT_SECONDS", "600")]
    [InlineData("BOWER_PACKS", "pack.bowerpack")]
    public void Missing_or_unsafe_settings_fail_start_up(string name, string? value)
    {
        Dictionary<string, string?> values = Environment();
        values[name] = value;

        Assert.Throws<InvalidOperationException>(() => Read(values));
    }

    [Theory]
    [InlineData("management")]
    [InlineData("Management")]
    [InlineData("pack-secret-value")]
    public void Privacy_profile_source_other_than_local_fails_start_up_with_a_fixed_message(string source)
    {
        Dictionary<string, string?> values = Environment();
        values["BOWER_PRIVACY_PROFILE_SOURCE"] = source;

        InvalidOperationException error = Assert.Throws<InvalidOperationException>(() => Read(values));

        Assert.Equal(
            "The Azure Functions collector supports only BOWER_PRIVACY_PROFILE_SOURCE=local. Export an approved " +
            "privacy profile version and set BOWER_PRIVACY_PROFILE instead.",
            error.Message);
        Assert.DoesNotContain(source, error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("local")]
    [InlineData(" LOCAL ")]
    public void Local_or_unset_privacy_profile_source_is_accepted(string? source)
    {
        Dictionary<string, string?> values = Environment();
        values["BOWER_PRIVACY_PROFILE_SOURCE"] = source;

        Assert.Equal("local", Read(values).PolicySources.PrivacyProfileSource);
    }

    [Fact]
    public void Scopes_file_and_inline_scopes_are_mutually_exclusive()
    {
        Dictionary<string, string?> values = Environment();
        values["BOWER_PRODUCER_SCOPES_FILE"] = "scopes.json";
        values["BOWER_PRODUCER_SCOPES_JSON"] = "[]";

        Assert.Throws<InvalidOperationException>(() => Read(values));
    }

    [Fact]
    public void Invalid_inline_scopes_fail_without_echoing_values()
    {
        FunctionSettings settings = Harness.Settings(scopesJson: """[{"producer":"x","application":{"name":"secret-app"},"extra":1}]""");

        FormatException error = Assert.Throws<FormatException>(() => new Harness(settings));

        Assert.DoesNotContain("secret-app", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Development_bypass_and_cli_credential_only_in_development()
    {
        Dictionary<string, string?> values = Environment();
        values["AZURE_FUNCTIONS_ENVIRONMENT"] = "Development";
        values["BOWER_DEVELOPMENT_AUTH"] = "true";
        values["BOWER_AZURE_CREDENTIAL"] = "azure-cli";
        values.Remove("BOWER_ENTRA_TENANT_ID");
        values.Remove("BOWER_ENTRA_AUDIENCE");

        FunctionSettings settings = Read(values);

        Assert.True(settings.DevelopmentAuthentication);
        Assert.Equal(new CredentialSelection(FunctionCredentialMode.AzureCli, null), FunctionCredentialFactory.Select(settings));
        Assert.IsType<AzureCliCredential>(FunctionCredentialFactory.Create(settings));
        Assert.Throws<InvalidOperationException>(() =>
            FunctionCredentialFactory.Select(settings with { Environment = "Production" }));
    }

    [Fact]
    public void Credential_defaults_to_system_assigned_managed_identity()
    {
        FunctionSettings settings = Read(Environment());

        CredentialSelection selection = FunctionCredentialFactory.Select(settings);

        Assert.Equal(FunctionCredentialMode.ManagedIdentity, selection.Mode);
        Assert.Null(selection.UserAssignedClientId);
        Assert.Equal("managed-identity:system-assigned", selection.Description);
        Assert.IsType<ManagedIdentityCredential>(FunctionCredentialFactory.Create(settings));
    }

    [Fact]
    public void Credential_uses_user_assigned_identity_only_when_its_client_id_is_set()
    {
        Dictionary<string, string?> values = Environment();
        values["BOWER_AZURE_CLIENT_ID"] = TestEntra.ProducerClientId;
        FunctionSettings settings = Read(values);

        CredentialSelection selection = FunctionCredentialFactory.Select(settings);

        Assert.Equal(FunctionCredentialMode.ManagedIdentity, selection.Mode);
        Assert.Equal(TestEntra.ProducerClientId, selection.UserAssignedClientId);
        Assert.Equal("managed-identity:user-assigned", selection.Description);
        Assert.IsType<ManagedIdentityCredential>(FunctionCredentialFactory.Create(settings));

        // Service Bus and Table Storage always use the Function App's system-assigned identity,
        // matching the Bicep role assignments even when a user-assigned identity is set for DCR ingestion.
        CredentialSelection hostSelection = FunctionCredentialFactory.SelectHostIdentity(settings);
        Assert.Equal(FunctionCredentialMode.ManagedIdentity, hostSelection.Mode);
        Assert.Null(hostSelection.UserAssignedClientId);
        Assert.Equal("managed-identity:system-assigned", hostSelection.Description);
        Assert.IsType<ManagedIdentityCredential>(FunctionCredentialFactory.CreateHostIdentity(settings));
    }

    [Fact]
    public void Packaged_default_policies_load_through_the_shared_policy_bundle()
    {
        PolicyBundle bundle = PolicyBundle.Load(new PolicyBundleSources
        {
            PolicyDirectory = Path.Combine(AppContext.BaseDirectory, "policies", "default")
        });

        Assert.Contains(bundle.Policies, policy => policy.Policy.Metadata.Id == "BWR-POL-AUTH-FAILURE");
        Assert.Null(bundle.PrivacyProfile);
    }

    [Fact]
    public void Bicep_is_identity_only_least_privilege_and_never_enables_the_development_bypass()
    {
        string bicep = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "deploy", "azure-function", "main.bicep"));
        string role = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "deploy", "azure-function", "dcr-role.bicep"));

        Assert.DoesNotContain("BOWER_DEVELOPMENT_AUTH", bicep, StringComparison.Ordinal);
        Assert.DoesNotContain("azure-cli", bicep, StringComparison.Ordinal);
        Assert.DoesNotContain("listKeys", bicep, StringComparison.Ordinal);
        Assert.DoesNotContain("AccountKey", bicep, StringComparison.Ordinal);
        Assert.DoesNotContain("SharedAccessKey", bicep, StringComparison.Ordinal);
        Assert.DoesNotContain("AzureWebJobsStorage'", bicep, StringComparison.Ordinal);
        Assert.Contains("{ name: 'AZURE_FUNCTIONS_ENVIRONMENT', value: 'Production' }", bicep, StringComparison.Ordinal);
        Assert.Contains("{ name: 'AzureWebJobsStorage__accountName', value: storage.name }", bicep, StringComparison.Ordinal);
        Assert.Contains("{ name: 'BOWER_AZURE_CREDENTIAL', value: 'managed-identity' }", bicep, StringComparison.Ordinal);
        Assert.Contains("allowSharedKeyAccess: false", bicep, StringComparison.Ordinal);
        Assert.Contains("disableLocalAuth: true", bicep, StringComparison.Ordinal);
        Assert.Contains("requiresDuplicateDetection: true", bicep, StringComparison.Ordinal);
        Assert.Contains("deadLetteringOnMessageExpiration: true", bicep, StringComparison.Ordinal);
        Assert.Contains("69a216fc-b8fb-44d8-bc22-1f3c2cd27a39", bicep, StringComparison.Ordinal); // Service Bus Data Sender
        Assert.Contains("4f6d3b9b-027b-4f4c-9142-0e5a2a2247e0", bicep, StringComparison.Ordinal); // Service Bus Data Receiver
        Assert.Contains("0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3", bicep, StringComparison.Ordinal); // Storage Table Data Contributor
        Assert.Contains("allowNonAustralianRegions", bicep, StringComparison.Ordinal);
        Assert.Contains("australiasoutheast", bicep, StringComparison.Ordinal);
        Assert.Contains("enablePrivateEndpoints", bicep, StringComparison.Ordinal);
        Assert.Contains("Microsoft.Insights/diagnosticSettings", bicep, StringComparison.Ordinal);
        Assert.Contains("httpsOnly: true", bicep, StringComparison.Ordinal);
        Assert.Contains("minTlsVersion: '1.2'", bicep, StringComparison.Ordinal);
        Assert.Contains("minimumTlsVersion: 'TLS1_2'", bicep, StringComparison.Ordinal);
        Assert.Equal(2, CountOf(bicep, "allow: false"));
        Assert.Contains("tier: 'FlexConsumption'", bicep, StringComparison.Ordinal);
        Assert.Contains("name: 'dotnet-isolated'", bicep, StringComparison.Ordinal);
        // The Flex Consumption stack must match the worker's target framework, or the host
        // starts a runtime the package was not built for.
        Version runtime = System.Environment.Version;
        Assert.Contains($"version: '{runtime.Major}.{runtime.Minor}'", bicep, StringComparison.Ordinal);
        Assert.Contains("param location string = 'australiaeast'", bicep, StringComparison.Ordinal);
        Assert.Contains("type: 'SystemAssigned'", bicep, StringComparison.Ordinal);
        // Monitoring Metrics Publisher is granted on the DCR only (and, optionally, the
        // Application Insights component) — never on a resource group or subscription.
        Assert.Contains("scope: dcr", role, StringComparison.Ordinal);
        Assert.Contains("3913510d-42f4-4e42-8a64-420c390055eb", role, StringComparison.Ordinal);
        Assert.DoesNotContain("scope: resourceGroup()", bicep, StringComparison.Ordinal);
        Assert.DoesNotContain("scope: subscription()", bicep, StringComparison.Ordinal);
        Assert.DoesNotContain("8e3af657-a8ff-443c-a75c-2fe8c4bcb635", bicep + role, StringComparison.Ordinal); // Owner
        Assert.DoesNotContain("b24988ac-6180-42a0-ab88-20f7382dd24c", bicep + role, StringComparison.Ordinal); // Contributor
    }

    [Fact]
    public void Apim_bicep_enforces_patterns_a_and_b_and_excludes_dead_letter_routes()
    {
        string apim = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "deploy", "azure-function", "apim.bicep"));

        Assert.Contains("param location string = 'australiaeast'", apim, StringComparison.Ordinal);
        Assert.Contains("allowNonAustralianRegions", apim, StringComparison.Ordinal);
        Assert.Contains("enableClientCertificate: true", apim, StringComparison.Ordinal);
        Assert.Contains("validateCertificateChain: true", apim, StringComparison.Ordinal);
        Assert.Contains("validateCertificateName: true", apim, StringComparison.Ordinal);
        Assert.Contains("<validate-azure-ad-token", apim, StringComparison.Ordinal);
        Assert.Contains("<value>Bower.Producer</value>", apim, StringComparison.Ordinal);
        Assert.Contains("<ip-filter action=\"allow\">", apim, StringComparison.Ordinal);
        Assert.Contains("context.Request.Certificate", apim, StringComparison.Ordinal);
        Assert.Contains("<rate-limit-by-key", apim, StringComparison.Ordinal);
        Assert.Contains("retry-after-header-name=\"Retry-After\"", apim, StringComparison.Ordinal);
        Assert.Contains("<set-header name=\"Ocp-Apim-Subscription-Key\" exists-action=\"delete\" />", apim, StringComparison.Ordinal);
        Assert.Contains("<set-query-parameter name=\"subscription-key\" exists-action=\"delete\" />", apim, StringComparison.Ordinal);
        Assert.Contains("<set-header name=\"Authorization\" exists-action=\"delete\" />", apim, StringComparison.Ordinal);
        Assert.Equal(2, CountOf(apim, "<validate-content unspecified-content-type-action=\"ignore\" max-size=\"1048576\" size-exceeded-action=\"prevent\" />"));
        Assert.Contains("<authentication-managed-identity", apim, StringComparison.Ordinal);
        Assert.Contains("Outbound VNet integration requires apimSku=StandardV2", apim, StringComparison.Ordinal);
        // Never leak subscription keys or expose operator dead-letter routes on the producer gateway.
        Assert.DoesNotContain("listSecrets", apim, StringComparison.Ordinal);
        Assert.DoesNotContain("urlTemplate: '/dead-letters", apim, StringComparison.Ordinal);
    }

    [Fact]
    public void Simplified_serverless_stack_composes_function_apim_key_vault_and_dcr_without_full_platform_resources()
    {
        string stack = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "deploy", "azure-serverless", "main.bicep"));
        string apimExtras = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "deploy", "azure-serverless", "apim-integration.bicep"));

        // Composes canonical Bower modules rather than duplicating schemas or policies.
        Assert.Contains("module sentinelPipeline '../bicep/main.bicep'", stack, StringComparison.Ordinal);
        Assert.Contains("module functionCollector '../azure-function/main.bicep'", stack, StringComparison.Ordinal);
        Assert.Contains("module apim '../azure-function/apim.bicep'", stack, StringComparison.Ordinal);
        Assert.Contains("module apimIntegration './modules/apim-integration.bicep'", stack, StringComparison.Ordinal);

        // Key Vault posture: RBAC-only, purge protection, soft delete, least-privilege Secrets User only.
        Assert.Contains("enableRbacAuthorization: true", stack, StringComparison.Ordinal);
        Assert.Contains("enableSoftDelete: true", stack, StringComparison.Ordinal);
        Assert.Contains("enablePurgeProtection: true", stack, StringComparison.Ordinal);
        Assert.Contains("4633458b-17de-408a-b874-0445c86b69e6", stack, StringComparison.Ordinal); // Key Vault Secrets User
        Assert.Contains("scope: keyVault", stack, StringComparison.Ordinal);
        Assert.Contains("secretIdentifier: item.secretIdentifier", apimExtras, StringComparison.Ordinal);

        // Fail-closed region, default-deny scopes, and private networking SKU guards.
        Assert.Contains("param location string = 'australiaeast'", stack, StringComparison.Ordinal);
        Assert.Contains("allowNonAustralianRegions", stack, StringComparison.Ordinal);
        Assert.Contains("param producerScopesJson string = '[]'", stack, StringComparison.Ordinal);
        Assert.Contains("param enableDurableQueue bool = true", stack, StringComparison.Ordinal);
        Assert.Contains("param enablePrivateNetworking bool = false", stack, StringComparison.Ordinal);
        Assert.Contains("enablePrivateNetworking=true with APIM enabled requires apimSku=StandardV2", stack, StringComparison.Ordinal);
        Assert.Contains("enablePrivateNetworking=true with enableDurableQueue=true requires serviceBusSku=Premium", stack, StringComparison.Ordinal);

        // API Management v2 fails to deploy into a subnet without a network security group.
        string apimSubnet = stack[stack.IndexOf("name: 'snet-apim'", StringComparison.Ordinal)..stack.IndexOf("name: 'snet-pe'", StringComparison.Ordinal)];
        Assert.Contains("id: nsgApim!.id", apimSubnet, StringComparison.Ordinal);
        Assert.Contains("destinationAddressPrefix: 'AzureKeyVault'", stack, StringComparison.Ordinal);

        // Operators need a private path to replay dead letters, and only from networks they name.
        Assert.Contains("param operatorSourceAddressPrefixes array = []", stack, StringComparison.Ordinal);
        Assert.Contains("securityRules: concat(operatorNetworkRules, [", stack, StringComparison.Ordinal);
        Assert.Contains("sourceAddressPrefixes: operatorSourceAddressPrefixes", stack, StringComparison.Ordinal);

        // Events that cannot reach Sentinel must raise an alert, not wait unseen.
        string queueAlerts = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "deploy", "azure-serverless", "queue-alerts.bicep"));
        Assert.Contains("module queueAlerts './modules/queue-alerts.bicep' = if (enableDurableQueue)", stack, StringComparison.Ordinal);
        Assert.Contains("metric: 'DeadletteredMessages'", queueAlerts, StringComparison.Ordinal);
        Assert.Contains("metric: 'ActiveMessages'", queueAlerts, StringComparison.Ordinal);

        // Identity-only: never leaks keys/secrets or assigns broad RBAC roles.
        Assert.DoesNotContain("listKeys", stack + apimExtras, StringComparison.Ordinal);
        Assert.DoesNotContain("listSecrets", stack + apimExtras, StringComparison.Ordinal);
        Assert.DoesNotContain("8e3af657-a8ff-443c-a75c-2fe8c4bcb635", stack + apimExtras, StringComparison.Ordinal); // Owner
        Assert.DoesNotContain("b24988ac-6180-42a0-ab88-20f7382dd24c", stack + apimExtras, StringComparison.Ordinal); // Contributor
        Assert.DoesNotContain("scope: resourceGroup()", stack + apimExtras, StringComparison.Ordinal);
        Assert.DoesNotContain("scope: subscription()", stack + apimExtras, StringComparison.Ordinal);

        // Excludes the rest of the full platform architecture (Container Apps, ACR, App Gateway, NFS FileStorage).
        Assert.DoesNotContain("Microsoft.App/managedEnvironments", stack, StringComparison.Ordinal);
        Assert.DoesNotContain("Microsoft.App/containerApps", stack, StringComparison.Ordinal);
        Assert.DoesNotContain("Microsoft.ContainerRegistry/", stack, StringComparison.Ordinal);
        Assert.DoesNotContain("Microsoft.Network/applicationGateways", stack, StringComparison.Ordinal);
        Assert.DoesNotContain("enabledProtocols: 'NFS'", stack, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("BOWER_SERVICEBUS_NAMESPACE", "Endpoint=sb://x.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=secret")]
    [InlineData("BOWER_SERVICEBUS_NAMESPACE", "https://bower.servicebus.windows.net")]
    [InlineData("BOWER_SERVICEBUS_NAMESPACE", "not-a-fqdn")]
    [InlineData("BOWER_SERVICEBUS_CONNECTION__fullyQualifiedNamespace", "")]
    [InlineData("BOWER_SERVICEBUS_CONNECTION__fullyQualifiedNamespace", "other-sb.servicebus.windows.net")]
    [InlineData("BOWER_SERVICEBUS_QUEUE_NAME", "")]
    [InlineData("BOWER_SERVICEBUS_QUEUE_NAME", "../escape")]
    [InlineData("BOWER_SERVICEBUS_TIER", "basic")]
    [InlineData("BOWER_SERVICEBUS_MAX_DELIVERY_COUNT", "0")]
    [InlineData("BOWER_SERVICEBUS_MAX_DELIVERY_COUNT", "101")]
    [InlineData("BOWER_ENQUEUE_TIMEOUT_SECONDS", "1")]
    [InlineData("BOWER_IDENTITY_TABLE_ENDPOINT", "http://storage.table.core.windows.net")]
    [InlineData("BOWER_IDENTITY_TABLE_ENDPOINT", "https://storage.table.core.windows.net?sig=sas")]
    [InlineData("BOWER_IDENTITY_TABLE_NAME", "1invalid")]
    [InlineData("BOWER_OPERATOR_AUDIENCE", "*")]
    public void Invalid_durable_queue_settings_fail_start_up(string name, string value)
    {
        Dictionary<string, string?> values = Environment();
        values["BOWER_SERVICEBUS_NAMESPACE"] = "bower-sb-test.servicebus.windows.net";
        values["BOWER_SERVICEBUS_CONNECTION__fullyQualifiedNamespace"] = "bower-sb-test.servicebus.windows.net";
        values["BOWER_SERVICEBUS_QUEUE_NAME"] = "bower-events";
        values["BOWER_IDENTITY_TABLE_ENDPOINT"] = "https://bowerfntest.table.core.windows.net";
        values[name] = value;

        Assert.Throws<InvalidOperationException>(() => Read(values));
    }

    [Fact]
    public void Durable_queue_requires_identity_table_and_trigger_settings_in_production()
    {
        Dictionary<string, string?> values = Environment();
        values["BOWER_SERVICEBUS_NAMESPACE"] = "bower-sb-test.servicebus.windows.net";

        Assert.Throws<InvalidOperationException>(() => Read(values));

        values["BOWER_IDENTITY_TABLE_ENDPOINT"] = "https://bowerfntest.table.core.windows.net";
        // Missing trigger connection namespace and explicit queue name still fails closed in Production.
        Assert.Throws<InvalidOperationException>(() => Read(values));

        values["BOWER_SERVICEBUS_CONNECTION__fullyQualifiedNamespace"] = "bower-sb-test.servicebus.windows.net";
        Assert.Throws<InvalidOperationException>(() => Read(values));

        values["BOWER_SERVICEBUS_QUEUE_NAME"] = "bower-events";
        FunctionSettings parsed = Read(values);
        Assert.True(parsed.DurableQueueEnabled);
        Assert.Equal("bower-sb-test.servicebus.windows.net", parsed.ServiceBusNamespace);
        Assert.Equal("bower-sb-test.servicebus.windows.net", parsed.ServiceBusTriggerNamespace);
        Assert.Equal("bower-events", parsed.ServiceBusQueueName);
        Assert.Equal(ServiceBusTier.Standard, parsed.ServiceBusTier);

        // Exact BOWER_SERVICEBUS_CONNECTION takes precedence over __fullyQualifiedNamespace in
        // the Functions host, so Production durable mode must reject it even when the child matches.
        values["BOWER_SERVICEBUS_CONNECTION"] = "Endpoint=sb://other-sb.servicebus.windows.net/;SharedAccessKeyName=x;SharedAccessKey=y";
        Assert.Throws<InvalidOperationException>(() => Read(values));
    }

    [Fact]
    public void Trigger_namespace_alone_keeps_direct_intake_mode_without_explicit_servicebus_namespace()
    {
        Dictionary<string, string?> values = Environment();
        values["BOWER_SERVICEBUS_CONNECTION__fullyQualifiedNamespace"] = "bower-sb-test.servicebus.windows.net";

        FunctionSettings parsed = Read(values);
        Assert.False(parsed.DurableQueueEnabled);
        Assert.Null(parsed.ServiceBusNamespace);
    }

    [Fact]
    public void Ingest_app_manifest_exposes_only_the_application_only_producer_role()
    {
        using JsonDocument ingest = JsonDocument.Parse(File.ReadAllText(
            Path.Combine(AppContext.BaseDirectory, "deploy", "entra", "ingest-api-app-manifest.json")));
        using JsonDocument management = JsonDocument.Parse(File.ReadAllText(
            Path.Combine(AppContext.BaseDirectory, "deploy", "entra", "api-app-manifest.json")));
        JsonElement root = ingest.RootElement;

        Assert.Equal("AzureADMyOrg", root.GetProperty("signInAudience").GetString());
        Assert.Equal(2, root.GetProperty("api").GetProperty("requestedAccessTokenVersion").GetInt32());
        Assert.Empty(root.GetProperty("api").GetProperty("oauth2PermissionScopes").EnumerateArray());
        JsonElement role = Assert.Single(root.GetProperty("appRoles").EnumerateArray());
        Assert.Equal(EntraProducerAuthenticator.ProducerRole, role.GetProperty("value").GetString());
        // Stable contract identifier: never regenerate once deployed.
        Assert.Equal("12859e27-8403-42a7-b3e4-66cc808de79f", role.GetProperty("id").GetString());
        Assert.Equal(["Application"], role.GetProperty("allowedMemberTypes").EnumerateArray().Select(item => item.GetString()));
        Assert.DoesNotContain(
            management.RootElement.GetProperty("appRoles").EnumerateArray(),
            item => item.GetProperty("value").GetString() == EntraProducerAuthenticator.ProducerRole
                || item.GetProperty("id").GetString() == role.GetProperty("id").GetString());
        Assert.DoesNotContain("secret", ingest.RootElement.GetRawText(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Query_value_handles_malformed_percent_encoding_without_throwing()
    {
        Assert.Equal("%ZZ", CollectorFunctions.QueryValue("?maxCount=%ZZ", "maxCount"));
        Assert.Equal("25", CollectorFunctions.QueryValue("?bad=%ZZ&maxCount=25", "maxCount"));
        Assert.Equal("10", CollectorFunctions.QueryValue("?maxCount=10", "MAXCOUNT"));
    }

    [Fact]
    public void Identity_hash_key_loader_rejects_oversized_files()
    {
        using TemporaryDirectory dir = new();
        string bigKey = Path.Combine(dir.Path, "oversized.key");
        File.WriteAllText(bigKey, new string('A', 5000));

        InvalidOperationException error = Assert.Throws<InvalidOperationException>(
            () => FunctionCollectorServices.LoadIdentityHashKey(bigKey));
        Assert.Contains("4096-byte limit", error.Message, StringComparison.Ordinal);
    }

    private static int CountOf(string text, string value)
    {
        int count = 0;
        for (int index = text.IndexOf(value, StringComparison.Ordinal); index >= 0;
             index = text.IndexOf(value, index + value.Length, StringComparison.Ordinal))
        {
            count++;
        }

        return count;
    }
}
