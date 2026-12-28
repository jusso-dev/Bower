using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Bower.Abstractions;

namespace Bower.Collector;

public enum SettingsFileState
{
    /// <summary><c>BOWER_SETTINGS_FILE</c> is unset.</summary>
    NotConfigured,

    /// <summary>The path is set but no file exists (a fresh MSI install). Not an error.</summary>
    NotPresent,

    /// <summary>The file passed the platform trust checks and its settings were applied.</summary>
    Applied
}

public sealed record SettingsFileResult(SettingsFileState State, string? Path, int Count);

/// <summary>
/// Optional operator settings file (<c>BOWER_SETTINGS_FILE</c>), applied to the process
/// environment before settings are read. File values override the service environment.
/// The MSI points it at <c>%ProgramData%\Bower\bower.env</c>, which upgrades and repairs never
/// rewrite. Format: one <c>KEY=VALUE</c> per line, only <c>BOWER_*</c> and <c>AZURE_*</c>
/// names, <c>#</c> or <c>;</c> comment lines, and a value optionally enclosed in one matching
/// pair of single or double quotes. There are no escapes, variable expansion or line
/// continuations (simpler than systemd <c>EnvironmentFile=</c>). Because the file can change
/// trust anchors, outputs and paths, it must be writable only by trusted principals: on
/// Windows only SYSTEM, Administrators or TrustedInstaller may own it or hold write rights on it
/// and its folder. Windows path components are opened without following reparse points,
/// locked against replacement and checked by handle before the file is read. On Linux each
/// component is opened without following symbolic links and checked by handle for owner and
/// mode. On macOS the path-based checks do not establish a race-safe trust boundary: ancestors,
/// ownership and Unix ACLs are not fully checked. macOS settings-file use remains outside the
/// qualified production rollout. Windows qualification requires the dedicated platform tests.
/// A missing file is
/// not an error (fresh installs have none) unless a <c>.txt</c> sibling suggests a renamed file;
/// a file that exists but fails these checks or cannot be read stops startup. Values are never
/// echoed in errors.
/// </summary>
public static partial class CollectorSettingsFile
{
    public const string Variable = "BOWER_SETTINGS_FILE";
    public const long MaximumBytes = 65_536;
    public const int MaximumEntries = 256;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static SettingsFileResult Apply(
        Func<string, string?>? read = null,
        Action<string, string>? write = null)
    {
        bool processEnvironment = read is null;
        read ??= Environment.GetEnvironmentVariable;
        write ??= Environment.SetEnvironmentVariable;
        if (processEnvironment)
        {
            StartupEnvironment.MarkCaptured();
        }
        string? path = read(Variable);
        if (string.IsNullOrWhiteSpace(path))
        {
            return new SettingsFileResult(SettingsFileState.NotConfigured, null, 0);
        }

        Dictionary<string, string>? values = Load(path);
        if (values is null)
        {
            return new SettingsFileResult(SettingsFileState.NotPresent, path, 0);
        }
        foreach ((string key, string value) in values)
        {
            StartupEnvironment.RecordOriginal(read, key, processEnvironment);
            write(key, value);
        }
        return new SettingsFileResult(SettingsFileState.Applied, path, values.Count);
    }

    /// <summary>
    /// The restart environment reconstructable by this process: its original supervisor-provided environment,
    /// overridden by <c>BOWER_SETTINGS_FILE</c> as it is on disk now (path-checked and parsed
    /// again), with the collector id resolved the way start-up resolves it but without writing.
    /// Supervisor environment edits made after startup are not visible here. Errors from these
    /// steps cause the signed <c>reload</c> pre-check to refuse an invalid, detected-untrusted or unreadable
    /// settings file, or an invalid
    /// <c>collector-id</c>, instead of restarting into a failed start.
    /// </summary>
    public static Func<string, string?> RestartReader(
        Func<string, string?>? process = null,
        IReadOnlyDictionary<string, string?>? originals = null)
    {
        process ??= Environment.GetEnvironmentVariable;
        originals ??= StartupEnvironment.Snapshot();
        string? Original(string name) => originals.TryGetValue(name, out string? value) ? value : process(name);
        string? path = Original(Variable);
        Dictionary<string, string>? file = string.IsNullOrWhiteSpace(path) ? null : Load(path);
        string? Restart(string name) => file is not null && file.TryGetValue(name, out string? value) ? value : Original(name);
        (string id, _) = CollectorIdentityFile.Resolve(
            Restart("BOWER_COLLECTOR_ID"), CollectorIdentityFile.QueuePath(Restart), () => Environment.MachineName, persist: false);
        return name => name == "BOWER_COLLECTOR_ID" ? id : Restart(name);
    }

    /// <summary>Null when the file does not exist; otherwise the path-checked, parsed settings.</summary>
    public static Dictionary<string, string>? Load(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || HttpGuardHelpers.ContainsControlOrUnpairedSurrogate(path))
        {
            throw new InvalidOperationException($"{Variable} path must not contain control characters or unpaired surrogates.");
        }

        string full;
        try
        {
            full = Path.GetFullPath(path);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new InvalidOperationException($"{Variable} path is invalid.", exception);
        }

        string content;
        try
        {
            using FileStream stream = OperatingSystem.IsLinux()
                ? LinuxSettingsFile.Open(full)
                : OperatingSystem.IsWindows()
                    ? WindowsSettingsFile.Open(full)
                    : new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows())
            {
                VerifyTrusted(full);
            }
            const long maximumRawBytes = MaximumBytes + 3;
            if (stream.Length > maximumRawBytes)
            {
                throw new InvalidOperationException($"{Variable} exceeds {MaximumBytes} bytes.");
            }
            // Length can change after it is checked. Bound the actual read as well, so
            // a concurrent writer cannot cause unbounded allocation.
            byte[] bytes = new byte[maximumRawBytes + 1];
            try
            {
                int count = 0;
                while (count < bytes.Length)
                {
                    int readCount = stream.Read(bytes, count, bytes.Length - count);
                    if (readCount == 0) break;
                    count += readCount;
                }
                if (count > maximumRawBytes)
                {
                    throw new InvalidOperationException($"{Variable} exceeds {MaximumBytes} bytes.");
                }
                int offset = count >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF ? 3 : 0;
                if (count - offset > MaximumBytes)
                {
                    throw new InvalidOperationException($"{Variable} exceeds {MaximumBytes} bytes.");
                }
                content = StrictUtf8.GetString(bytes, offset, count - offset);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
        catch (DecoderFallbackException exception)
        {
            throw new InvalidOperationException($"{Variable} must be valid UTF-8.", exception);
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            if (File.Exists(full + ".txt"))
            {
                throw new InvalidOperationException(
                    $"{Variable} {full} does not exist but {Path.GetFileName(full)}.txt does; rename it (editors can add .txt).");
            }
            return null;
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or IOException)
        {
            throw new InvalidOperationException($"{Variable} {full} exists but cannot be read by the collector.", exception);
        }
        return Parse(content);
    }

    public static Dictionary<string, string> Parse(string content)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (content.Length > 0 && content[0] == '\uFEFF')
        {
            content = content[1..];
        }

        if (HttpGuardHelpers.ContainsUnpairedSurrogate(content))
        {
            throw new InvalidOperationException($"{Variable} must not contain unpaired UTF-16 surrogates.");
        }

        Dictionary<string, string> values = new(StringComparer.Ordinal);
        string[] lines = content.Split('\n');
        for (int index = 0; index < lines.Length; index++)
        {
            string line = lines[index].Trim();
            if (line.Length == 0 || line[0] is '#' or ';')
            {
                continue;
            }
            int equals = line.IndexOf('=', StringComparison.Ordinal);
            string key = equals < 0 ? line : line[..equals].Trim();
            if (equals < 0 || !Name().IsMatch(key) || key == Variable)
            {
                throw new InvalidOperationException($"{Variable} line {index + 1} is not a BOWER_* or AZURE_* KEY=VALUE setting.");
            }
            string value = line[(equals + 1)..].Trim();
            if (value.Length > 0 && value[0] is '"' or '\'')
            {
                if (value.Length < 2 || value[^1] != value[0])
                {
                    throw new InvalidOperationException($"{Variable} line {index + 1} has an unterminated quote.");
                }
                value = value[1..^1];
            }
            if (value.Any(c => char.IsControl(c) && c != '\t') || CollectorSettings.HasUnpairedSurrogate(value))
            {
                throw new InvalidOperationException($"{Variable} line {index + 1} contains an invalid control or unpaired surrogate character.");
            }
            if (!values.TryAdd(key, value))
            {
                throw new InvalidOperationException($"{Variable} line {index + 1} repeats {key}.");
            }
            if (values.Count > MaximumEntries)
            {
                throw new InvalidOperationException($"{Variable} has more than {MaximumEntries} settings.");
            }
        }
        return values;
    }

    /// <summary>Checks platform trust rules; use <see cref="Load"/> to bind verification to the bytes read.</summary>
    public static void VerifyTrusted(string path)
    {
        if (OperatingSystem.IsLinux())
        {
            using FileStream verified = LinuxSettingsFile.Open(Path.GetFullPath(path));
            return;
        }
        if (OperatingSystem.IsWindows())
        {
            using FileStream verified = WindowsSettingsFile.Open(Path.GetFullPath(path));
            return;
        }
        string directory = Path.GetDirectoryName(path) ?? ".";
        if (new FileInfo(path).LinkTarget is not null)
        {
            throw new InvalidOperationException($"{Variable} must not be a symbolic link.");
        }
        foreach (string item in new[] { path, directory })
        {
            if ((File.GetUnixFileMode(item) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
            {
                throw new InvalidOperationException($"{Variable}: {item} must not be group- or world-writable.");
            }
        }
    }

    [SupportedOSPlatform("windows")]
    internal static void VerifyWindows(RawSecurityDescriptor descriptor, string item, bool directory, bool ancestor = false)
    {
        const FileSystemRights WriteRights =
            FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteExtendedAttributes
            | FileSystemRights.WriteAttributes | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles
            | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership
            | (FileSystemRights)0x40000000 /* GENERIC_WRITE */ | (FileSystemRights)0x10000000 /* GENERIC_ALL */;
        // Standard drive roots/ProgramData permit child creation and ordinary attribute
        // writes. Descendants are opened relative to verified parent handles, never by
        // following a mutable absolute ancestor path. Existing children are independently
        // checked and locked; the immediate settings folder still forbids all writes.
        FileSystemRights rejectedRights = ancestor
            ? WriteRights & ~(FileSystemRights.WriteData | FileSystemRights.AppendData
                | FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes)
            : WriteRights;
        if (descriptor.DiscretionaryAcl is null)
        {
            throw new InvalidOperationException($"{Variable} must have a restrictive discretionary ACL.");
        }
        foreach (GenericAce ace in descriptor.DiscretionaryAcl)
        {
            // Do not silently ignore callback/object/compound grants that the ordinary
            // FileSystemAccessRule view might omit. Standard file ACLs need only these.
            if (ace.AceType is not AceType.AccessAllowed and not AceType.AccessDenied)
            {
                throw new InvalidOperationException($"{Variable} uses an unsupported discretionary ACL entry.");
            }
        }
        if (descriptor.Owner is not SecurityIdentifier owner || !IsTrustedWindows(owner))
        {
            throw new InvalidOperationException(
                $"{Variable}: {item} must be owned by SYSTEM or Administrators (icacls \"{item}\" /setowner *S-1-5-32-544).");
        }
        foreach (CommonAce rule in descriptor.DiscretionaryAcl)
        {
            // Inherit-only entries on the folder apply to children, which are checked themselves.
            bool appliesHere = !directory || !rule.AceFlags.HasFlag(AceFlags.InheritOnly);
            if (rule.AceQualifier == AceQualifier.AccessAllowed && appliesHere && ((FileSystemRights)rule.AccessMask & rejectedRights) != 0
                && !IsTrustedWindows(rule.SecurityIdentifier))
            {
                throw new InvalidOperationException(
                    $"{Variable}: {item} grants unsafe write access (mask 0x{rule.AccessMask:X8}) to {rule.SecurityIdentifier.Value}; only SYSTEM and Administrators may write it.");
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool IsTrustedWindows(SecurityIdentifier sid) =>
        sid.IsWellKnown(WellKnownSidType.LocalSystemSid)
        || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)
        || sid.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"; // TrustedInstaller

    [GeneratedRegex(@"^(BOWER|AZURE)_[A-Z0-9_]{1,128}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Name();
}
