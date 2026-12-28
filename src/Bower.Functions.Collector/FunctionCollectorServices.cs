using System.Security.Cryptography;
using Azure.Core;
using Azure.Monitor.Ingestion;
using Bower.Abstractions;
using Bower.Core;
using Bower.Output.AzureLogsIngestion;
using Bower.Packs;
using Bower.PolicyEngine;
using Bower.Redaction;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Bower.Functions.Collector;

/// <summary>
/// Composition shared by <c>Program</c> and tests. Everything is loaded once at start-up;
/// invalid policy, privacy profile, packs or producer scopes stop the worker.
/// </summary>
public static class FunctionCollectorServices
{
    public static IServiceCollection AddBowerFunctionCollector(
        this IServiceCollection services,
        FunctionSettings settings,
        IOutputAdapter? output = null,
        IProducerAuthenticator? authenticator = null,
        TokenCredential? credential = null,
        IDurableIngestBroker? durableQueue = null,
        IEventIdentityStore? identityStore = null,
        IOperatorAuthenticator? operatorAuthenticator = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(settings);
        settings.Validate();

        PolicyBundle bundle = PolicyBundle.Load(settings.PolicySources);
        DeterministicPolicyEvaluator evaluator = new(bundle.Policies);
        // Same redaction path as the HTTP collector: privacy profile (including custom
        // detectors) through JsonEventRedactor, then signed pack detections.
        IEventRedactor redactor = new PackDetectionRedactor(
            new JsonEventRedactor(bundle.Privacy), evaluator,
            bundle.LoadedPacks.SelectMany(pack => pack.Detections).ToArray());
        ProducerAuthorization authorization = settings.ProducerScopesJson is not null
            ? ProducerAuthorization.FromJson(settings.ProducerScopesJson)
            : new ProducerAuthorization(settings.ProducerScopesFile);

        TokenCredential outputCredential = credential ?? FunctionCredentialFactory.Create(settings);
        TokenCredential hostCredential = credential ?? FunctionCredentialFactory.CreateHostIdentity(settings);

        services.AddSingleton(settings);
        services.AddSingleton(bundle);
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton<ITelemetryPolicyEvaluator>(evaluator);
        services.AddSingleton(redactor);
        services.AddSingleton(authorization);
        services.AddSingleton<EventIdentityConflicts>();
        IProducerAuthenticator resolvedAuthenticator = authenticator ?? CreateAuthenticator(settings);
        services.AddSingleton(resolvedAuthenticator);
        services.AddSingleton(operatorAuthenticator ?? CreateOperatorAuthenticator(
            settings,
            (resolvedAuthenticator as EntraProducerAuthenticator)?.Metadata));
        services.AddSingleton(output ?? CreateOutput(settings, outputCredential));

        IDurableIngestBroker? resolvedQueue = durableQueue ?? CreateDurableQueue(settings, hostCredential);
        if (resolvedQueue is not null)
        {
            services.AddSingleton(resolvedQueue);
        }

        IEventIdentityStore? resolvedIdentityStore = identityStore ?? CreateIdentityStore(settings, hostCredential);
        if (resolvedIdentityStore is not null)
        {
            services.AddSingleton(resolvedIdentityStore);
        }

        services.AddSingleton(provider => new ServiceBusDeliveryProcessor(
            settings,
            provider.GetRequiredService<IOutputAdapter>(),
            provider.GetRequiredService<TimeProvider>(),
            provider.GetRequiredService<ILogger<ServiceBusDeliveryProcessor>>(),
            broker: resolvedQueue,
            identityStore: resolvedIdentityStore));

        byte[]? identityHashKey = LoadIdentityHashKey(settings.IdentityHashKeyFile);

        services.AddSingleton(provider => new FunctionCollector(
            settings,
            bundle,
            redactor,
            evaluator,
            authorization,
            provider.GetRequiredService<IProducerAuthenticator>(),
            provider.GetRequiredService<IOutputAdapter>(),
            provider.GetRequiredService<TimeProvider>(),
            provider.GetRequiredService<ILogger<FunctionCollector>>(),
            resolvedQueue,
            resolvedIdentityStore,
            provider.GetRequiredService<IOperatorAuthenticator>(),
            provider.GetRequiredService<EventIdentityConflicts>(),
            identityHashKey));
        return services;
    }

    private const int MaximumKeyFileBytes = 4096;

    internal static byte[]? LoadIdentityHashKey(string? keyFilePath)
    {
        if (string.IsNullOrWhiteSpace(keyFilePath))
        {
            return null;
        }

        if (HttpGuardHelpers.ContainsControlOrUnpairedSurrogate(keyFilePath))
        {
            throw new InvalidOperationException(
                "BOWER_IDENTITY_HASH_KEY_FILE path must not contain control or invalid Unicode characters.");
        }

        const int maximumRawBytes = MaximumKeyFileBytes + 3;
        byte[] buffer = new byte[maximumRawBytes + 1];
        int totalRead = 0;
        string raw;
        try
        {
            try
            {
                using FileStream stream = new(keyFilePath, FileMode.Open, FileAccess.Read, FileShare.Read);
                while (totalRead < buffer.Length)
                {
                    int read = stream.Read(buffer, totalRead, buffer.Length - totalRead);
                    if (read == 0)
                    {
                        break;
                    }

                    totalRead += read;
                }
            }
            catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
            {
                throw new InvalidOperationException("BOWER_IDENTITY_HASH_KEY_FILE does not exist.", exception);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                throw new InvalidOperationException("BOWER_IDENTITY_HASH_KEY_FILE could not be read.", exception);
            }

            if (totalRead > maximumRawBytes)
            {
                throw new InvalidOperationException(
                    $"BOWER_IDENTITY_HASH_KEY_FILE exceeds the {MaximumKeyFileBytes}-byte limit.");
            }

            ReadOnlySpan<byte> span = buffer.AsSpan(0, totalRead);
            if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
            {
                span = span[3..];
            }

            if (span.Length > MaximumKeyFileBytes)
            {
                throw new InvalidOperationException(
                    $"BOWER_IDENTITY_HASH_KEY_FILE exceeds the {MaximumKeyFileBytes}-byte limit.");
            }

            raw = new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true)
                .GetString(span)
                .Trim();
        }
        catch (System.Text.DecoderFallbackException)
        {
            throw new InvalidOperationException("BOWER_IDENTITY_HASH_KEY_FILE must contain valid UTF-8 base64 key material.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }

        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(raw);
        }
        catch (FormatException)
        {
            throw new InvalidOperationException("BOWER_IDENTITY_HASH_KEY_FILE must contain a base64-encoded key of at least 32 bytes.");
        }

        if (decoded.Length < 32)
        {
            CryptographicOperations.ZeroMemory(decoded);
            throw new InvalidOperationException("BOWER_IDENTITY_HASH_KEY_FILE must contain at least 32 bytes of key material.");
        }

        return decoded;
    }

    public static IProducerAuthenticator CreateAuthenticator(FunctionSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        settings.Validate();
        return settings.DevelopmentAuthentication
            ? new DevelopmentProducerAuthenticator()
            : new EntraProducerAuthenticator(settings.EntraTenantId!, settings.EntraAudience!, settings.ProducerClaim);
    }

    public static IOperatorAuthenticator CreateOperatorAuthenticator(
        FunctionSettings settings,
        Microsoft.IdentityModel.Protocols.IConfigurationManager<Microsoft.IdentityModel.Protocols.OpenIdConnect.OpenIdConnectConfiguration>? sharedMetadata = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        settings.Validate();
        return settings.DevelopmentAuthentication
            ? new DevelopmentOperatorAuthenticator()
            : new EntraOperatorAuthenticator(
                settings.EntraTenantId!,
                settings.OperatorAudience ?? settings.EntraAudience!,
                sharedMetadata);
    }

    public static IDurableIngestBroker? CreateDurableQueue(FunctionSettings settings, TokenCredential credential)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(credential);
        if (!settings.DurableQueueEnabled)
        {
            return null;
        }

        return new AzureServiceBusIngestBroker(
            settings.ServiceBusNamespace!,
            settings.ServiceBusQueueName,
            settings.ServiceBusTier,
            credential);
    }

    public static IEventIdentityStore? CreateIdentityStore(FunctionSettings settings, TokenCredential credential)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(credential);
        if (!settings.DurableQueueEnabled)
        {
            return null;
        }

        return settings.IdentityTableEndpoint is not null
            ? new TableEventIdentityStore(settings.IdentityTableEndpoint, settings.IdentityTableName, credential)
            : new InMemoryEventIdentityStore();
    }

    public static AzureLogsIngestionOutput CreateOutput(
        FunctionSettings settings,
        TokenCredential credential,
        LogsIngestionClientOptions? clientOptions = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        clientOptions ??= new LogsIngestionClientOptions();
        // Keep SDK retries short and bounded; durable mode retries via Service Bus, direct mode via producer.
        clientOptions.Retry.MaxRetries = 2;
        clientOptions.Retry.Delay = TimeSpan.FromMilliseconds(500);
        clientOptions.Retry.MaxDelay = TimeSpan.FromSeconds(4);
        clientOptions.Retry.NetworkTimeout = TimeSpan.FromSeconds(20);
        return new AzureLogsIngestionOutput(
            new AzureLogsIngestionOptions
            {
                Id = "azure-logs-ingestion",
                // Durable Service Bus delivery shares one adaptive concurrency controller across
                // batches on the worker instance (#94); direct HTTP mode bounds each request.
                ConcurrencyScope = settings.DurableQueueEnabled
                    ? ConcurrencyScope.Output
                    : ConcurrencyScope.Delivery,
                Endpoint = settings.LogsIngestionEndpoint!,
                DcrImmutableId = settings.DcrImmutableId!,
                StreamName = settings.StreamName
            },
            credential,
            clientOptions);
    }
}
