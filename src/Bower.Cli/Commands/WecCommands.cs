using Bower.Source.WindowsEventLog;

namespace Bower.Cli.Commands;

internal static class WecCommands
{
    /// <summary>
    /// bower wec subscription generate --config FILE --subscription ID [--mode MinLatency|Normal|MinBandwidth|Custom]
    ///   [--max-items N --max-latency-seconds N] [--heartbeat-seconds N] [--read-existing]
    ///   [--subscription-id NAME] [--allowed-domain-computers SDDL] [--issuer-ca THUMBPRINT]... [--log-file CHANNEL] [--out FILE]
    /// </summary>
    public static int GenerateSubscription(string[] args)
    {
        string? outputPath = CliOptions.Get(args, "--out") is { } rawOut
            ? CliOptions.ValidatePath(rawOut, "--out")
            : null;
        WindowsEventLogSourceConfiguration configuration =
            WindowsEventLogSourceConfigurationLoader.LoadFile(CliOptions.Required(args, "--config"));
        string id = CliOptions.Required(args, "--subscription");
        WindowsEventSubscriptionOptions subscription = configuration.Subscriptions.FirstOrDefault(item => item.Id == id)
            ?? throw new ArgumentException($"Subscription '{CliOptions.SanitiseStatusText(id, 64)}' is not in the configuration file.");
        string modeText = CliOptions.Get(args, "--mode") ?? nameof(WecDeliveryMode.MinLatency);
        if (string.IsNullOrEmpty(modeText)
            || !modeText.All(char.IsAsciiLetter)
            || !Enum.TryParse(modeText, ignoreCase: false, out WecDeliveryMode mode)
            || !Enum.IsDefined(mode))
        {
            throw new ArgumentException("--mode must be MinLatency, Normal, MinBandwidth or Custom.");
        }

        int? Optional(string name)
        {
            if (!CliOptions.Has(args, name))
            {
                return null;
            }

            string raw = CliOptions.Required(args, name);
            return int.TryParse(raw, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out int parsed)
                ? parsed
                : throw new ArgumentException($"{name} must be an integer.");
        }
        IReadOnlyList<string> issuers = CliOptions.All(args, "--issuer-ca");
        WecSubscriptionOptions options = new(
            mode,
            Optional("--max-items"),
            Optional("--max-latency-seconds"),
            CliOptions.Int(args, "--heartbeat-seconds", 900),
            CliOptions.Has(args, "--read-existing"),
            CliOptions.Get(args, "--subscription-id"),
            CliOptions.Get(args, "--allowed-domain-computers"),
            issuers.Count == 0 ? null : issuers,
            CliOptions.Get(args, "--log-file") ?? "ForwardedEvents");
        string xml = WecSubscription.Generate(subscription, options);
        if (outputPath is not null)
        {
            File.WriteAllText(outputPath, xml, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            Console.Error.WriteLine($"Wrote {outputPath}. On the WEC host: wecutil cs \"{outputPath}\"");
        }
        else
        {
            Console.Write(xml);
        }

        return 0;
    }
}
