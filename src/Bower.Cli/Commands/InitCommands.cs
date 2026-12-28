using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Bower.Integrity;
using Bower.Packs;

namespace Bower.Cli.Commands;

/// <summary>
/// One-command bootstrap for a hardened Linux syslog transformation setup using Azure
/// Managed Identity (MSI) by default and zero static secrets.
/// </summary>
internal static partial class InitCommands
{
    private static readonly (string AppName, int Parser)[] LinuxSyslogRoutes =
    [
        ("sshd", 0),
        ("sshd-session", 0),
        ("sudo", 1),
        ("useradd", 2),
        ("usermod", 2),
        ("userdel", 2),
        ("groupadd", 2),
        ("groupdel", 2),
        ("gpasswd", 2)
    ];

    public static int LinuxSyslog(string[] args)
    {
        string mode = CliOptions.Get(args, "--mode") ?? "local-msi";
        if (mode is not ("local-msi" or "gateway-relp" or "gateway-tls"))
        {
            throw new ArgumentException("--mode must be local-msi, gateway-relp, or gateway-tls.");
        }

        string outputMode = CliOptions.Get(args, "--output") ?? "azure-logs-ingestion";
        if (outputMode is not ("azure-logs-ingestion" or "ama-syslog"))
        {
            throw new ArgumentException("--output must be azure-logs-ingestion or ama-syslog.");
        }

        string outDirRaw = CliOptions.Get(args, "--out-dir") is { } explicitOutDir
            ? CliOptions.ValidatePath(explicitOutDir, "--out-dir")
            : Path.Combine(Directory.GetCurrentDirectory(), "bower-linux-syslog");
        string outDir = Path.GetFullPath(outDirRaw);
        string? explicitPackSource = CliOptions.Get(args, "--pack-source") is { } rawPackSource
            ? CliOptions.ValidatePath(rawPackSource, "--pack-source")
            : null;
        string packSource = ResolvePackSource(explicitPackSource);
        string? dceEndpoint = ValidateDceEndpoint(CliOptions.Get(args, "--dce-endpoint"));
        string? dcrId = ValidateDcrId(CliOptions.Get(args, "--dcr-id"));
        string? azureClientId = ValidateAzureClientId(CliOptions.Get(args, "--azure-client-id"));
        string collectorHost = ValidateHost(CliOptions.Get(args, "--collector-host") ?? "bower-collector.example.internal");
        string? existingSigningKeyPath = CliOptions.Get(args, "--signing-key") is { } rawSigningKey
            ? CliOptions.ValidatePath(rawSigningKey, "--signing-key")
            : null;
        bool jsonOutput = CliOptions.Has(args, "--json");

        string[] allowedSenders = ResolveAllowedSenders(mode, CliOptions.Get(args, "--allowed-senders"));

        string? existingSigningKeyPem = null;
        string? existingPublicKeyPem = null;
        if (!string.IsNullOrWhiteSpace(existingSigningKeyPath))
        {
            existingSigningKeyPem = CliOptions.ReadBoundedText(existingSigningKeyPath, CliOptions.MaximumPemKeyBytes, "Signing key", clearBuffer: true);
            if (!existingSigningKeyPem.Contains("PRIVATE KEY", StringComparison.Ordinal))
            {
                throw new ArgumentException("--signing-key must be a PEM-encoded ECDSA private key.");
            }

            using ECDsa key = ECDsa.Create();
            key.ImportFromPem(existingSigningKeyPem);
            existingPublicKeyPem = key.ExportSubjectPublicKeyInfoPem();
            _ = DetachedSigner.KeyIdFromPublicKeyPem(existingPublicKeyPem);
        }

        string keysDir = Path.Combine(outDir, "keys");
        string packsDir = Path.Combine(outDir, "packs");
        string secretsDir = Path.Combine(outDir, "secrets");
        string configDir = Path.Combine(outDir, "config");
        string rsyslogDir = Path.Combine(outDir, "rsyslog");
        foreach (string dir in new[] { keysDir, packsDir, secretsDir, configDir, rsyslogDir })
        {
            Directory.CreateDirectory(dir);
        }

        // 1. Signing keypair (keep private key offline; never deploy it to the collector host).
        string privateKeyPem;
        string publicKeyPem;
        string publicKeyPath = Path.Combine(keysDir, "bower-signing.pub.pem");
        string? generatedPrivateKeyPath = null;
        if (existingSigningKeyPem is not null && existingPublicKeyPem is not null)
        {
            privateKeyPem = existingSigningKeyPem;
            publicKeyPem = existingPublicKeyPem;
            File.WriteAllText(publicKeyPath, publicKeyPem);
        }
        else
        {
            string privateKeyPath = Path.Combine(keysDir, "bower-signing.key.pem");
            if (File.Exists(privateKeyPath))
            {
                throw new InvalidOperationException($"{privateKeyPath} already exists; refusing to overwrite a signing key. Pass --signing-key to reuse it or choose a fresh --out-dir.");
            }

            (privateKeyPem, publicKeyPem, _) = DetachedSigner.GenerateKeyPair();
            WriteSecretFile(privateKeyPath, privateKeyPem);
            File.WriteAllText(publicKeyPath, publicKeyPem);
            generatedPrivateKeyPath = privateKeyPath;
        }

        // 2. Build, sample-test, sign, and verify the pack.
        string builtPackPath = PackArchive.Build(packSource, privateKeyPem, packsDir);
        LoadedPack verified = PackArchive.Load(builtPackPath, [publicKeyPem]);
        string packFileName = Path.GetFileName(builtPackPath);

        // 3. Random 32-byte base64 HMAC pseudonymisation key (0600 on Unix; never printed).
        string hmacKeyPath = Path.Combine(secretsDir, "bower-hmac.key");
        if (!File.Exists(hmacKeyPath))
        {
            byte[] hmacBytes = RandomNumberGenerator.GetBytes(32);
            try
            {
                string hmacKey = Convert.ToBase64String(hmacBytes);
                WriteSecretFile(hmacKeyPath, hmacKey + "\n");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(hmacBytes);
            }
        }

        // 4. Write syslog.json, source-expectations.json, bower.env, rsyslog snippet, and apply-linux.sh.
        string syslogPath = Path.Combine(configDir, "syslog.json");
        File.WriteAllText(syslogPath, BuildSyslogConfigJson(mode, allowedSenders, verified.Manifest.Id));

        string expectationsPath = Path.Combine(configDir, "source-expectations.json");
        File.WriteAllText(expectationsPath, BuildSourceExpectationsJson());

        string envPath = Path.Combine(configDir, "bower.env");
        File.WriteAllText(envPath, BuildBowerEnv(outputMode, packFileName, dceEndpoint, dcrId, azureClientId));

        string rsyslogPath = Path.Combine(rsyslogDir, "60-bower-linux-security.conf");
        File.WriteAllText(rsyslogPath, BuildRsyslogConfig(mode, collectorHost));

        string applyScriptPath = Path.Combine(outDir, "apply-linux.sh");
        File.WriteAllText(applyScriptPath, BuildApplyScript(mode, packFileName));
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(
                applyScriptPath,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                | UnixFileMode.GroupRead | UnixFileMode.GroupExecute
                | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        }

        LinuxSyslogInitOutput result = new(
            true,
            mode,
            outputMode,
            outDir,
            verified.Manifest.Id,
            verified.Manifest.Version,
            verified.SignedByKeyId,
            verified.Manifest.PackHash,
            builtPackPath,
            publicKeyPath,
            syslogPath,
            expectationsPath,
            envPath,
            rsyslogPath,
            applyScriptPath,
            mode == "local-msi" ? "none (loopback RELP)" : "mutual TLS (/etc/bower/syslog/*.pem)",
            outputMode == "azure-logs-ingestion" ? "managed-identity (zero client secrets)" : "ama-syslog (host AMA managed identity)");

        if (jsonOutput)
        {
            Console.WriteLine(JsonSerializer.Serialize(result, CliJsonContext.Default.LinuxSyslogInitOutput));
            return 0;
        }

        Console.WriteLine($"Prepared Bower Linux syslog bundle in {outDir}");
        Console.WriteLine($"  Mode:              {result.Mode} ({result.SyslogTransport})");
        Console.WriteLine($"  Output & Identity: {result.Output} ({result.AzureIdentity})");
        Console.WriteLine($"  Signed pack:       {result.PackId}@{result.PackVersion} (key {result.SignedByKeyId}, hash {result.PackHash})");
        if (generatedPrivateKeyPath is not null)
        {
            Console.WriteLine($"  Signing key:       {generatedPrivateKeyPath} (keep offline in a vault; apply-linux.sh does not copy it)");
        }

        Console.WriteLine("  Next steps:");
        if (outputMode == "azure-logs-ingestion" && (dceEndpoint is null || dcrId is null))
        {
            Console.WriteLine("    1. Deploy deploy/bicep/main.bicep with ingestPrincipalObjectId=<VM-or-Arc-MSI-principalId> and add BOWER_DCE_ENDPOINT / BOWER_DCR_ID to config/bower.env.");
            Console.WriteLine($"    2. Run: sudo {applyScriptPath}");
        }
        else
        {
            Console.WriteLine($"    1. Run: sudo {applyScriptPath}");
            Console.WriteLine("    2. Prove Sentinel arrival: bower evidence run --collector-url http://127.0.0.1:4319");
        }

        return 0;
    }

    private static string ResolvePackSource(string? explicitPath)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
        {
            string full = Path.GetFullPath(explicitPath);
            if (!File.Exists(Path.Combine(full, "pack.yaml")))
            {
                throw new ArgumentException($"Pack source does not contain pack.yaml: {full}");
            }

            return full;
        }

        string[] candidates =
        [
            Path.Combine(Directory.GetCurrentDirectory(), "packs", "linux-syslog-security"),
            Path.Combine(AppContext.BaseDirectory, "packs", "linux-syslog-security"),
            "/usr/share/bower/packs/linux-syslog-security"
        ];
        foreach (string candidate in candidates)
        {
            if (File.Exists(Path.Combine(candidate, "pack.yaml")))
            {
                return Path.GetFullPath(candidate);
            }
        }

        throw new ArgumentException("Could not find packs/linux-syslog-security. Pass --pack-source PATH.");
    }

    private static string? ValidateDceEndpoint(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        if (CliOptions.ContainsControlCharacter(value)
            || CliOptions.ContainsUnpairedSurrogate(value)
            || !Uri.TryCreate(value.Trim(), UriKind.Absolute, out Uri? uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(uri.Host)
            || !string.IsNullOrEmpty(uri.UserInfo)
            || uri.AbsolutePath is not ("/" or "")
            || !string.IsNullOrEmpty(uri.Query)
            || !string.IsNullOrEmpty(uri.Fragment))
        {
            throw new ArgumentException("--dce-endpoint must be an HTTPS origin URL without a path, query or fragment (for example https://<name>.australiaeast-1.ingest.monitor.azure.com).");
        }

        return uri.GetLeftPart(UriPartial.Authority);
    }

    private static string? ValidateDcrId(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        string trimmed = value.Trim();
        if (!DcrIdPattern().IsMatch(trimmed))
        {
            throw new ArgumentException("--dcr-id must be an immutable DCR ID starting with 'dcr-' (letters, digits and hyphens only).");
        }

        return trimmed;
    }

    private static string? ValidateAzureClientId(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        if (!Guid.TryParse(value.Trim(), out Guid parsed) || parsed == Guid.Empty)
        {
            throw new ArgumentException("--azure-client-id must be a non-zero GUID (user-assigned Managed Identity client ID).");
        }

        return parsed.ToString("D");
    }

    private static string ValidateHost(string value)
    {
        string trimmed = value.Trim();
        if (!HostPattern().IsMatch(trimmed))
        {
            throw new ArgumentException("--collector-host must contain letters, digits, dots, hyphens or colons only.");
        }

        return trimmed;
    }

    private static string[] ResolveAllowedSenders(string mode, string? raw)
    {
        if (mode == "local-msi")
        {
            return ["127.0.0.1"];
        }

        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new ArgumentException($"--allowed-senders (comma-separated IPs or CIDRs, e.g. 10.20.0.0/24) is required for --mode {mode}.");
        }

        string[] entries = raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (entries.Length is < 1 or > 64)
        {
            throw new ArgumentException("--allowed-senders must list 1 to 64 IP addresses or CIDR ranges.");
        }

        foreach (string entry in entries)
        {
            ValidateSenderCidr(entry);
        }

        return entries;
    }

    internal static bool ContainsDotNetProject(string root) =>
        Directory.EnumerateFiles(
            root,
            "*.csproj",
            new EnumerationOptions
            {
                RecurseSubdirectories = true,
                IgnoreInaccessible = true,
                AttributesToSkip = FileAttributes.ReparsePoint
            }).Any();

    private static void ValidateSenderCidr(string entry)
    {
        string safeEntry = CliOptions.SanitiseStatusText(entry, 64);
        int slash = entry.IndexOf('/', StringComparison.Ordinal);
        string ipText = slash < 0 ? entry : entry[..slash];
        if (!TryParseCanonicalAddress(ipText, out IPAddress? ip))
        {
            throw new ArgumentException($"Invalid IP or CIDR in --allowed-senders: '{safeEntry}'.");
        }

        if (slash >= 0)
        {
            string prefixText = entry[(slash + 1)..];
            int max = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
            if (prefixText.Length is < 1 or > 3
                || !prefixText.All(char.IsAsciiDigit)
                || (prefixText.Length > 1 && prefixText[0] == '0'))
            {
                throw new ArgumentException($"Invalid CIDR prefix in --allowed-senders: '{safeEntry}'.");
            }

            int prefix = int.Parse(prefixText, System.Globalization.CultureInfo.InvariantCulture);
            if (prefix > max)
            {
                throw new ArgumentException($"Invalid CIDR prefix in --allowed-senders: '{safeEntry}'.");
            }

            byte[] bytes = ip.GetAddressBytes();
            for (int bit = prefix; bit < max; bit++)
            {
                if ((bytes[bit / 8] & (0x80 >> (bit % 8))) != 0)
                {
                    throw new ArgumentException($"CIDR in --allowed-senders must have zero host bits: '{safeEntry}'.");
                }
            }
        }
    }

    /// <summary>Matches SyslogSourceConfigurationLoader.TryParseAddress: canonical IP text only.</summary>
    private static bool TryParseCanonicalAddress(string text, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out IPAddress? address)
    {
        address = null;
        if (string.IsNullOrEmpty(text)
            || !text.All(character => char.IsAsciiHexDigit(character) || character is ':' or '.')
            || !IPAddress.TryParse(text, out IPAddress? parsed))
        {
            return false;
        }

        if (parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            if (text != parsed.ToString())
            {
                return false;
            }
        }
        else if (text.Contains('.', StringComparison.Ordinal))
        {
            string embedded = text[(text.LastIndexOf(':') + 1)..];
            if (!IPAddress.TryParse(embedded, out IPAddress? ipv4) || embedded != ipv4.ToString())
            {
                return false;
            }
        }

        address = parsed;
        return true;
    }

    private static string BuildSyslogConfigJson(string mode, string[] allowedSenders, string packId)
    {
        using MemoryStream stream = new();
        using (Utf8JsonWriter writer = new(stream, new JsonWriterOptions { Indented = true }))
        {
            writer.WriteStartObject();
            writer.WriteString("apiVersion", "bower.security/v1");
            writer.WriteString("kind", "SyslogSource");
            writer.WriteStartArray("listeners");
            writer.WriteStartObject();

            bool isLocal = mode == "local-msi";
            bool isRelp = mode is "local-msi" or "gateway-relp";
            writer.WriteString("id", isLocal ? "linux-local-relp" : isRelp ? "linux-security-relp" : "linux-security-tls");
            writer.WriteString("protocol", isRelp ? "relp" : "tls");
            writer.WriteString("address", isLocal ? "127.0.0.1" : "0.0.0.0");
            writer.WriteNumber("port", isRelp ? 20514 : 6514);
            writer.WriteStartArray("allowedSenders");
            foreach (string sender in allowedSenders)
            {
                writer.WriteStringValue(sender);
            }

            writer.WriteEndArray();
            writer.WriteNumber("idleTimeoutSeconds", 0);
            writer.WriteNumber("frameTimeoutSeconds", 60);
            writer.WriteNumber("maximumConnections", isLocal ? 16 : 128);

            if (!isLocal)
            {
                writer.WriteStartObject("tls");
                writer.WriteString("certificateFile", "/etc/bower/syslog/server.pem");
                writer.WriteString("privateKeyFile", "/etc/bower/syslog/server-key.pem");
                writer.WriteString("clientCertificateAuthorityFile", "/etc/bower/syslog/senders-ca.pem");
                writer.WriteEndObject();
            }

            writer.WriteStartArray("routes");
            foreach ((string appName, int parser) in LinuxSyslogRoutes)
            {
                writer.WriteStartObject();
                writer.WriteString("appName", appName);
                writer.WriteString("pack", packId);
                writer.WriteNumber("parser", parser);
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(stream.ToArray()) + "\n";
    }

    private static string BuildSourceExpectationsJson() =>
        """
        {
          "apiVersion": "bower.security/v1",
          "kind": "SourceExpectations",
          "sources": [
            {
              "application": "linux-syslog",
              "environment": "production",
              "maximumSilenceMinutes": 60
            }
          ]
        }
        """;

    private static string BuildBowerEnv(
        string outputMode,
        string packFileName,
        string? dceEndpoint,
        string? dcrId,
        string? azureClientId)
    {
        StringBuilder sb = new();
        sb.AppendLine("# Generated by `bower init linux-syslog`.");
        sb.AppendLine("# Uses Azure Managed Identity (MSI) by default: zero client secrets or stored tokens.");
        sb.AppendLine("BOWER_ENVIRONMENT=production");
        sb.AppendLine($"BOWER_PACKS=/etc/bower/packs/{packFileName}");
        sb.AppendLine("BOWER_PACK_TRUSTED_KEYS=/etc/bower/keys/bower-signing.pub.pem");
        sb.AppendLine("BOWER_PRIVACY_HMAC_KEY_FILE=/etc/bower/secrets/bower-hmac.key");
        sb.AppendLine("BOWER_PRIVACY_HMAC_KEY_ID=linux-syslog-k1");
        sb.AppendLine("BOWER_SYSLOG_CONFIG=/etc/bower/syslog.json");
        sb.AppendLine("BOWER_SOURCE_EXPECTATIONS=/etc/bower/source-expectations.json");
        sb.AppendLine($"BOWER_OUTPUT={outputMode}");
        if (outputMode == "azure-logs-ingestion")
        {
            sb.AppendLine("BOWER_AZURE_CREDENTIAL=managed-identity");
            if (azureClientId is not null)
            {
                sb.AppendLine($"BOWER_AZURE_CLIENT_ID={azureClientId}");
            }
            else
            {
                sb.AppendLine("# Set BOWER_AZURE_CLIENT_ID only for a user-assigned Managed Identity (leave unset for VM/Arc system-assigned MSI).");
            }

            sb.AppendLine(dceEndpoint is not null
                ? $"BOWER_DCE_ENDPOINT={dceEndpoint}"
                : "#BOWER_DCE_ENDPOINT=https://<name>.australiaeast-1.ingest.monitor.azure.com");
            sb.AppendLine(dcrId is not null
                ? $"BOWER_DCR_ID={dcrId}"
                : "#BOWER_DCR_ID=dcr-<immutable-id>");
            sb.AppendLine("BOWER_STREAM_NAME=Custom-BowerSecurity");
        }
        else
        {
            sb.AppendLine("BOWER_AMA_SYSLOG_FACILITY=local4");
            sb.AppendLine("BOWER_AMA_SYSLOG_MAX_BYTES=7680");
        }

        return sb.ToString();
    }

    private static string BuildRsyslogConfig(string mode, string collectorHost)
    {
        if (mode == "local-msi")
        {
            return """
                # /etc/rsyslog.d/60-bower-linux-security.conf
                # Local loopback RELP to Bower Collector on this host (zero TLS certificates required).
                # Requires rsyslog-relp (apt install rsyslog-relp / dnf install rsyslog-relp).
                global(maxMessageSize="64k")
                module(load="omrelp")
                main_queue(queue.timeoutEnqueue="86400000")

                ruleset(name="bower_linux_security") {
                  action(
                    name="bower_local_relp"
                    type="omrelp"
                    target="127.0.0.1"
                    port="20514"
                    template="RSYSLOG_SyslogProtocol23Format"
                    windowSize="128"
                    timeout="90"
                    conn.timeout="10"
                    rebindInterval="0"
                    queue.type="LinkedList"
                    queue.filename="bower_linux_security"
                    queue.saveOnShutdown="on"
                    queue.size="200000"
                    queue.highWatermark="150000"
                    queue.lowWatermark="100000"
                    queue.maxDiskSpace="2g"
                    queue.timeoutEnqueue="86400000"
                    queue.discardMark="200000"
                    queue.discardSeverity="8"
                    queue.checkpointInterval="100"
                    action.resumeRetryCount="-1"
                    action.resumeInterval="5"
                    action.reportSuspension="on"
                  )
                }

                if $programname == ['sshd', 'sshd-session', 'sudo', 'useradd', 'usermod', 'userdel', 'groupadd', 'groupdel', 'gpasswd'] then {
                  call bower_linux_security
                }
                """;
        }

        if (mode == "gateway-relp")
        {
            return $$"""
                # /etc/rsyslog.d/60-bower-linux-security.conf
                # Fleet Linux sender forwarding selected security programs over RELP + mutual TLS to the Bower gateway.
                # Requires rsyslog-relp (apt install rsyslog-relp / dnf install rsyslog-relp).
                global(maxMessageSize="64k")
                module(load="omrelp")
                main_queue(queue.timeoutEnqueue="86400000")

                ruleset(name="bower_linux_security") {
                  action(
                    name="bower_gateway_relp"
                    type="omrelp"
                    target="{{collectorHost}}"
                    port="20514"
                    template="RSYSLOG_SyslogProtocol23Format"
                    tls="on"
                    tls.cacert="/etc/pki/bower/collector-ca.pem"
                    tls.mycert="/etc/pki/bower/sender.pem"
                    tls.myprivkey="/etc/pki/bower/sender-key.pem"
                    tls.authmode="name"
                    tls.permittedpeer=["{{collectorHost}}"]
                    windowSize="128"
                    timeout="90"
                    conn.timeout="10"
                    rebindInterval="0"
                    queue.type="LinkedList"
                    queue.filename="bower_linux_security"
                    queue.saveOnShutdown="on"
                    queue.size="200000"
                    queue.highWatermark="150000"
                    queue.lowWatermark="100000"
                    queue.maxDiskSpace="2g"
                    queue.timeoutEnqueue="86400000"
                    queue.discardMark="200000"
                    queue.discardSeverity="8"
                    queue.checkpointInterval="100"
                    action.resumeRetryCount="-1"
                    action.resumeInterval="5"
                    action.reportSuspension="on"
                  )
                }

                if $programname == ['sshd', 'sshd-session', 'sudo', 'useradd', 'usermod', 'userdel', 'groupadd', 'groupdel', 'gpasswd'] then {
                  call bower_linux_security
                }
                """;
        }

        return $$"""
            # /etc/rsyslog.d/60-bower-linux-security.conf
            # Fleet Linux sender forwarding selected security programs over RFC 5424 TLS (TCP/6514) to the Bower gateway.
            global(
              DefaultNetstreamDriverCAFile="/etc/pki/bower/collector-ca.pem"
              DefaultNetstreamDriverCertFile="/etc/pki/bower/sender.pem"
              DefaultNetstreamDriverKeyFile="/etc/pki/bower/sender-key.pem"
            )

            if $programname == ['sshd', 'sshd-session', 'sudo', 'useradd', 'usermod', 'userdel', 'groupadd', 'groupdel', 'gpasswd'] then {
              action(
                type="omfwd"
                target="{{collectorHost}}"
                port="6514"
                protocol="tcp"
                TCP_Framing="octet-counted"
                StreamDriver="gtls"
                StreamDriverMode="1"
                StreamDriverAuthMode="x509/name"
                StreamDriverPermittedPeers="{{collectorHost}}"
                gnutlsPriorityString="NORMAL:-VERS-TLS1.3:-VERS-TLS1.1:-VERS-TLS1.0"
                RebindInterval="0"
                ResendLastMSGOnReconnect="on"
                KeepAlive="on"
                KeepAlive.Time="60"
                KeepAlive.Interval="10"
                KeepAlive.Probes="6"
                queue.type="LinkedList"
                queue.filename="bower_linux_security"
                queue.saveOnShutdown="on"
                queue.maxDiskSpace="2g"
                action.resumeRetryCount="-1"
                action.resumeInterval="5"
                action.reportSuspension="on"
                template="RSYSLOG_SyslogProtocol23Format"
              )
            }
            """;
    }

    private static string BuildApplyScript(string mode, string packFileName)
    {
        StringBuilder sb = new();
        sb.AppendLine("#!/usr/bin/env bash");
        sb.AppendLine("# Generated by `bower init linux-syslog`. Review before running as root.");
        sb.AppendLine("# Never copies keys/bower-signing.key.pem onto the collector host.");
        sb.AppendLine("set -euo pipefail");
        sb.AppendLine("here=\"$(cd \"$(dirname \"${BASH_SOURCE[0]}\")\" && pwd)\"");
        sb.AppendLine("[ \"$(id -u)\" -eq 0 ] || { echo 'Run with sudo.' >&2; exit 2; }");
        sb.AppendLine("id bower >/dev/null 2>&1 || { echo 'Install the bower-collector deb or rpm package first.' >&2; exit 2; }");
        sb.AppendLine();
        sb.AppendLine("install -d -o root -g root -m 0755 /etc/bower/keys /etc/bower/packs");
        sb.AppendLine("install -d -o root -g bower -m 0750 /etc/bower/secrets /etc/bower/syslog");
        sb.AppendLine("install -o root -g root -m 0644 \"$here/keys/bower-signing.pub.pem\" /etc/bower/keys/bower-signing.pub.pem");
        sb.AppendLine($"install -o root -g root -m 0644 \"$here/packs/{packFileName}\" \"/etc/bower/packs/{packFileName}\"");
        sb.AppendLine("install -o root -g bower -m 0640 \"$here/secrets/bower-hmac.key\" /etc/bower/secrets/bower-hmac.key");
        sb.AppendLine("install -o root -g bower -m 0640 \"$here/config/syslog.json\" /etc/bower/syslog.json");
        sb.AppendLine("install -o root -g bower -m 0640 \"$here/config/source-expectations.json\" /etc/bower/source-expectations.json");
        sb.AppendLine("install -o root -g bower -m 0640 \"$here/config/bower.env\" /etc/bower/bower.env");
        sb.AppendLine();
        if (mode == "local-msi")
        {
            sb.AppendLine("install -o root -g root -m 0644 \"$here/rsyslog/60-bower-linux-security.conf\" /etc/rsyslog.d/60-bower-linux-security.conf");
            sb.AppendLine("if ! rsyslogd -N1 >/dev/null 2>&1; then");
            sb.AppendLine("  echo 'rsyslog configuration check failed. Ensure rsyslog-relp is installed (apt install rsyslog-relp / dnf install rsyslog-relp).' >&2");
            sb.AppendLine("  rsyslogd -N1");
            sb.AppendLine("  exit 1");
            sb.AppendLine("fi");
            sb.AppendLine("systemctl restart bower.service");
            sb.AppendLine("systemctl restart rsyslog.service");
        }
        else
        {
            sb.AppendLine("echo 'Collector files installed. Ensure /etc/bower/syslog/{server.pem,server-key.pem,senders-ca.pem} exist before starting bower.service.'");
            sb.AppendLine("echo 'Distribute rsyslog/60-bower-linux-security.conf to your Linux senders.'");
            sb.AppendLine("systemctl restart bower.service");
        }

        sb.AppendLine("echo 'Applied Bower Linux syslog configuration. Run `bower doctor` and `bower evidence run --collector-url http://127.0.0.1:4319` to verify.'");
        return sb.ToString();
    }

    private static void WriteSecretFile(string path, string content)
    {
        if (OperatingSystem.IsWindows())
        {
            File.WriteAllText(path, content);
            return;
        }

        // Create with 0600 atomically so private key / HMAC bytes are never exposed under a wider umask.
        FileStreamOptions options = new()
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
        };
        using StreamWriter writer = new(path, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), options);
        writer.Write(content);
    }

    [GeneratedRegex(@"^dcr-[A-Za-z0-9-]{1,124}\z")]
    private static partial Regex DcrIdPattern();

    [GeneratedRegex(@"^[A-Za-z0-9._:-]{1,253}\z")]
    private static partial Regex HostPattern();
}
