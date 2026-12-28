function Invoke-BowerPrivacyProfilePreview {
    <#
    .SYNOPSIS
    Previews how a privacy profile redacts a sample event, on the management API.

    .DESCRIPTION
    Calls POST /api/privacy-profiles/preview with the profile content and a sample JSON
    event (at most 64 KiB). The server uses a random per-request HMAC key and neither
    persists nor logs the sample or the result. Returns validity, errors, the redacted
    sample and the findings (detector, action and path). Use synthetic samples; do not
    paste production secrets. Requires the Bower.Operator app role or higher.

    .PARAMETER Path
    Privacy profile YAML file.

    .PARAMETER Content
    Privacy profile YAML text.

    .PARAMETER Sample
    Sample event: a JSON string or an object (serialised to JSON).

    .PARAMETER SamplePath
    File containing the sample JSON event.

    .EXAMPLE
    Invoke-BowerPrivacyProfilePreview -Path ./contoso.privacy.yaml -SamplePath ./sample-event.json

    Shows the redacted sample and findings.

    .EXAMPLE
    $sample = @{ attributes = @{ note = 'employee EMP-123456 reset MFA' } }
    (Invoke-BowerPrivacyProfilePreview -Path ./contoso.privacy.yaml -Sample $sample).findings

    Lists which detectors matched a synthetic sample.

    .OUTPUTS
    Bower.PrivacyProfilePreview
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType('Bower.PrivacyProfilePreview')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path')]
        [Parameter(Mandatory, ParameterSetName = 'PathSampleFile')]
        [ValidateNotNullOrEmpty()]
        [string] $Path,

        [Parameter(Mandatory, ParameterSetName = 'Content')]
        [Parameter(Mandatory, ParameterSetName = 'ContentSampleFile')]
        [ValidateNotNullOrEmpty()]
        [string] $Content,

        [Parameter(Mandatory, ParameterSetName = 'Path')]
        [Parameter(Mandatory, ParameterSetName = 'Content')]
        [ValidateNotNull()]
        [object] $Sample,

        [Parameter(Mandatory, ParameterSetName = 'PathSampleFile')]
        [Parameter(Mandatory, ParameterSetName = 'ContentSampleFile')]
        [ValidateNotNullOrEmpty()]
        [string] $SamplePath
    )

    try {
        $profileText = Read-BowerProfileContent -Path $Path -Content $Content
        $sampleText = if ($SamplePath) {
            if ($SamplePath -match '[\x00-\x1F\x7F-\x9F]' -or (Test-BowerHasUnpairedSurrogate -Value $SamplePath)) {
                throw [System.ArgumentException]::new('Sample path must not contain control characters or unpaired UTF-16 surrogates.')
            }
            $resolvedSample = (Resolve-Path -LiteralPath $SamplePath -ErrorAction Stop).ProviderPath
            if (-not (Test-Path -LiteralPath $resolvedSample -PathType Leaf)) {
                throw [System.IO.FileNotFoundException]::new("Sample file '$SamplePath' was not found.")
            }
            $maxRaw = 65536 + 3
            $stream = [System.IO.File]::Open($resolvedSample, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
            try {
                if ($stream.CanSeek -and $stream.Length -gt $maxRaw) {
                    throw [System.ArgumentException]::new('Sample must be at most 64 KiB of JSON.')
                }
                $buffer = [byte[]]::new($maxRaw + 1)
                $totalRead = 0
                while ($totalRead -lt $buffer.Length) {
                    $read = $stream.Read($buffer, $totalRead, $buffer.Length - $totalRead)
                    if ($read -le 0) {
                        break
                    }
                    $totalRead += $read
                }
                if ($totalRead -gt $maxRaw) {
                    throw [System.ArgumentException]::new('Sample must be at most 64 KiB of JSON.')
                }
                $sampleOffset = if ($totalRead -ge 3 -and $buffer[0] -eq 0xEF -and $buffer[1] -eq 0xBB -and $buffer[2] -eq 0xBF) { 3 } else { 0 }
                $sampleLen = $totalRead - $sampleOffset
                if ($sampleLen -gt 65536) {
                    throw [System.ArgumentException]::new('Sample must be at most 64 KiB of JSON.')
                }
                $strictUtf8 = [System.Text.UTF8Encoding]::new($false, $true)
                try {
                    $strictUtf8.GetString($buffer, $sampleOffset, $sampleLen)
                }
                catch [System.Text.DecoderFallbackException] {
                    throw [System.ArgumentException]::new('Sample file must be valid UTF-8 text.')
                }
            }
            finally {
                $stream.Dispose()
            }
        }
        elseif ($Sample -is [string]) {
            $Sample.TrimStart([char]0xFEFF)
        }
        else {
            $Sample | ConvertTo-Json -Depth 32 -Compress
        }

        if (Test-BowerHasUnpairedSurrogate -Value $sampleText) {
            throw [System.ArgumentException]::new('Sample must not contain unpaired UTF-16 surrogates.')
        }
        if ([string]::IsNullOrWhiteSpace($sampleText)) {
            throw [System.ArgumentException]::new('Sample must be valid JSON.')
        }
        if ([System.Text.Encoding]::UTF8.GetByteCount($sampleText) -gt 65536) {
            throw [System.ArgumentException]::new('Sample must be at most 64 KiB of JSON.')
        }
        try {
            $null = $sampleText | ConvertFrom-Json -Depth 32 -ErrorAction Stop
        }
        catch {
            throw [System.ArgumentException]::new('Sample must be valid JSON.')
        }

        Invoke-BowerManagementApi -Method POST -Path '/privacy-profiles/preview' -Body @{ content = $profileText; sample = $sampleText } |
            Add-BowerTypeName -TypeName 'Bower.PrivacyProfilePreview'
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}
