namespace Bower.Abstractions;

/// <summary>Request correlation for a final ingest refusal that cannot safely echo an event ID.</summary>
public static class IngestReceipt
{
    public const string Header = "X-Bower-Ingest-Request";

    public static bool IsValid(string? value) => value?.Length == 32 && Guid.TryParseExact(value, "N", out _);
}
