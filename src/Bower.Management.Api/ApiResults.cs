namespace Bower.Management.Api;

internal static class ApiResults
{
    public static IResult Error(string message, int statusCode) =>
        Results.Json(new ErrorResponse(message), ManagementJsonContext.Default.ErrorResponse, statusCode: statusCode);

    public static IResult ServiceUnavailable(string message) =>
        Error(message, StatusCodes.Status503ServiceUnavailable);

    public static IResult ReasonRequired() =>
        Results.ValidationProblem(
            new Dictionary<string, string[]>
            {
                ["reason"] = ["A reason of 1–500 characters is required."]
            });

    public static bool IsHexId(string? value, int length = 32) =>
        value is not null && value.Length == length && ManagementStore.IsLowerHex(value);
}
