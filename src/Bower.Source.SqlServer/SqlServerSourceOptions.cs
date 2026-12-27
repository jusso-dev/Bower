using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

namespace Bower.Source.SqlServer;

public enum SqlServerCursorKind
{
    Incrementing,
    Timestamp,
    Composite
}

/// <summary>What to do when a mapped row exceeds <see cref="SqlServerSourceOptions.MaximumRecordBytes"/>.</summary>
public enum SqlServerOversizedRecordHandling
{
    /// <summary>Drop previous/new values, flag the record and keep the cursor moving.</summary>
    OmitValues,

    /// <summary>Stop the source until an operator intervenes.</summary>
    Fail
}

public sealed record SqlServerColumnMappings
{
    public string Sequence { get; init; } = "AuditId";

    public string EventTime { get; init; } = "EventTime";

    public string Username { get; init; } = "Username";

    public string Action { get; init; } = "Action";

    public string TargetType { get; init; } = "TargetType";

    public string TargetId { get; init; } = "TargetId";

    public string PreviousValue { get; init; } = "PreviousValue";

    public string NewValue { get; init; } = "NewValue";

    public string SourceIpAddress { get; init; } = "SourceIp";
}

public sealed partial record SqlServerSourceOptions
{
    public required string SourceId { get; init; }

    public required string ConnectionString { get; init; }

    public string Schema { get; init; } = "dbo";

    public required string Table { get; init; }

    public SqlServerColumnMappings Columns { get; init; } = new();

    public SqlServerCursorKind CursorKind { get; init; } = SqlServerCursorKind.Incrementing;

    public int BatchSize { get; init; } = 1_000;

    public int CommandTimeoutSeconds { get; init; } = 30;

    public TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(30);

    public TimeSpan TimestampOverlap { get; init; } = TimeSpan.Zero;

    public long InitialSequence { get; init; }

    public DateTimeOffset InitialTimestamp { get; init; } = DateTimeOffset.UnixEpoch;

    public int MaximumRecordBytes { get; init; } = 65_536;

    public SqlServerOversizedRecordHandling OversizedRecords { get; init; } =
        SqlServerOversizedRecordHandling.OmitValues;

    /// <summary>
    /// Incrementing and composite cursors do not advance past rows newer than this window.
    /// Identity values are assigned at insert but become visible at commit, so a row with a
    /// lower id can appear after a higher one; holding back recent rows stops the cursor
    /// skipping them. Transactions open longer than this window can still be skipped.
    /// </summary>
    public TimeSpan CommitSettleDelay { get; init; } = TimeSpan.FromSeconds(5);

    public void Validate()
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(SourceId);
        ArgumentException.ThrowIfNullOrWhiteSpace(ConnectionString);
        ArgumentException.ThrowIfNullOrWhiteSpace(Table);
        ArgumentNullException.ThrowIfNull(Columns);

        if (SourceId.Length > 128 || SourceId.Any(char.IsControl) || ContainsUnpairedSurrogate(SourceId))
        {
            throw new ArgumentException("Source identifier must be at most 128 non-control characters without unpaired surrogates.");
        }

        if (!Enum.IsDefined(CursorKind))
        {
            throw new ArgumentOutOfRangeException(nameof(CursorKind), "SQL cursor kind is unsupported.");
        }

        if (!Enum.IsDefined(OversizedRecords))
        {
            throw new ArgumentOutOfRangeException(nameof(OversizedRecords), "Oversized record handling mode is unsupported.");
        }

        ValidateIdentifier(Schema, nameof(Schema));
        ValidateIdentifier(Table, nameof(Table));
        ValidateIdentifier(Columns.Sequence, nameof(Columns.Sequence));
        ValidateIdentifier(Columns.EventTime, nameof(Columns.EventTime));
        ValidateIdentifier(Columns.Username, nameof(Columns.Username));
        ValidateIdentifier(Columns.Action, nameof(Columns.Action));
        ValidateIdentifier(Columns.TargetType, nameof(Columns.TargetType));
        ValidateIdentifier(Columns.TargetId, nameof(Columns.TargetId));
        ValidateIdentifier(Columns.PreviousValue, nameof(Columns.PreviousValue));
        ValidateIdentifier(Columns.NewValue, nameof(Columns.NewValue));
        ValidateIdentifier(Columns.SourceIpAddress, nameof(Columns.SourceIpAddress));

        if (BatchSize is < 1 or > 10_000)
        {
            throw new ArgumentOutOfRangeException(
                nameof(BatchSize),
                "Batch size must be between 1 and 10,000.");
        }

        if (CommandTimeoutSeconds is < 1 or > 300)
        {
            throw new ArgumentOutOfRangeException(
                nameof(CommandTimeoutSeconds),
                "Command timeout must be between 1 and 300 seconds.");
        }

        if (PollInterval < TimeSpan.FromSeconds(1) || PollInterval > TimeSpan.FromDays(1))
        {
            throw new ArgumentOutOfRangeException(
                nameof(PollInterval),
                "Poll interval must be between one second and one day.");
        }

        if (TimestampOverlap < TimeSpan.Zero || TimestampOverlap > TimeSpan.FromDays(1))
        {
            throw new ArgumentOutOfRangeException(
                nameof(TimestampOverlap),
                "Timestamp overlap must be between zero and one day.");
        }

        if (CursorKind != SqlServerCursorKind.Timestamp && TimestampOverlap != TimeSpan.Zero)
        {
            throw new ArgumentException(
                "Timestamp overlap is only valid for timestamp cursors.");
        }

        if (CommitSettleDelay < TimeSpan.Zero || CommitSettleDelay > TimeSpan.FromHours(1))
        {
            throw new ArgumentOutOfRangeException(
                nameof(CommitSettleDelay),
                "Commit settle delay must be between zero and one hour.");
        }

        if (InitialSequence < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(InitialSequence));
        }

        if (MaximumRecordBytes is < 1_024 or > 16_777_216)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaximumRecordBytes),
                "Maximum record size must be between 1 KiB and 16 MiB.");
        }

        if ((long)BatchSize * MaximumRecordBytes > 67_108_864)
        {
            throw new ArgumentException(
                "Batch size multiplied by maximum record size cannot exceed 64 MiB.");
        }

        if (ConnectionString.Length > 4_096
            || ConnectionString.Any(char.IsControl)
            || ContainsUnpairedSurrogate(ConnectionString))
        {
            throw new ArgumentException(
                "SQL Server connection string is invalid.",
                nameof(ConnectionString));
        }

        SqlConnectionStringBuilder connection;
        try
        {
            connection = new SqlConnectionStringBuilder(ConnectionString);
        }
        catch (Exception exception) when (exception is ArgumentException or FormatException or KeyNotFoundException)
        {
            throw new ArgumentException(
                "SQL Server connection string is invalid.",
                nameof(ConnectionString));
        }

        if (connection.ApplicationIntent != ApplicationIntent.ReadOnly)
        {
            throw new ArgumentException(
                "SQL Server connection must set ApplicationIntent=ReadOnly.");
        }
    }

    internal string MappingKey =>
        string.Join(
            '|',
            Schema,
            Table,
            Columns.Sequence,
            Columns.EventTime,
            Columns.Username,
            Columns.Action,
            Columns.TargetType,
            Columns.TargetId,
            Columns.PreviousValue,
            Columns.NewValue,
            Columns.SourceIpAddress);

    private static void ValidateIdentifier(string value, string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value, name);
        if (value.Length > 128 ||
            !IdentifierPattern().IsMatch(value))
        {
            throw new ArgumentException(
                "SQL identifiers must start with a letter or underscore and contain only letters, numbers or underscores.",
                name);
        }
    }

    private static bool ContainsUnpairedSurrogate(string value)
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

    [GeneratedRegex(
        @"\A[A-Za-z_][A-Za-z0-9_]*\z",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 100)]
    private static partial Regex IdentifierPattern();
}
