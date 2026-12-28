function Resolve-BowerExistingFile {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $Path,

        [Parameter(Mandatory)]
        [string] $Name
    )

    if ($Path -match '[\x00-\x1F\x7F-\x9F]' -or (Test-BowerCliHasUnpairedSurrogate -Value $Path)) {
        throw [System.ArgumentException]::new("$Name path must not contain control characters or unpaired UTF-16 surrogates.")
    }
    $resolved = Resolve-Path -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $resolved -or -not (Test-Path -LiteralPath $resolved.ProviderPath -PathType Leaf)) {
        throw [System.IO.FileNotFoundException]::new("$Name '$Path' was not found.")
    }
    $resolved.ProviderPath
}

function Invoke-BowerLocalPrivacyValidation {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string] $Path,

        [string] $HmacKeyFile,

        [string] $SamplePath,

        [string] $BowerPath
    )

    $arguments = [System.Collections.Generic.List[string]]::new()
    $arguments.AddRange([string[]]@('privacy', 'validate', (Resolve-BowerExistingFile -Path $Path -Name 'Privacy profile')))
    if ($HmacKeyFile) {
        $arguments.AddRange([string[]]@('--hmac-key-file', (Resolve-BowerExistingFile -Path $HmacKeyFile -Name 'HMAC key file')))
    }
    if ($SamplePath) {
        $arguments.AddRange([string[]]@('--sample', (Resolve-BowerExistingFile -Path $SamplePath -Name 'Sample')))
    }

    $bower = Resolve-BowerCliPath -Name 'bower' -Path $BowerPath
    $run = Invoke-BowerCli -FilePath $bower -ArgumentList $arguments.ToArray()

    $summary = $null
    if (-not [string]::IsNullOrWhiteSpace($run.StdOut)) {
        try {
            $summary = $run.StdOut.TrimStart([char]0xFEFF) | ConvertFrom-Json -ErrorAction Stop
        }
        catch {
            $summary = $null
        }
    }
    if ($summary -isnot [System.Management.Automation.PSCustomObject]) {
        throw [System.InvalidOperationException]::new(
            "bower privacy validate did not return a JSON summary (exit code $($run.ExitCode)): $(Get-BowerCliErrorText -Text $run.StdErr)")
    }

    $valid = @($summary.PSObject.Properties.Name) -contains 'valid' -and $summary.valid -eq $true
    if ($run.ExitCode -ne 0 -and $valid) {
        Write-Warning "bower privacy validate reported valid but exited with code $($run.ExitCode)."
    }
    $summary
}

function Invoke-BowerRemotePrivacyValidation {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string] $Path,

        [string] $Content
    )

    $request = Get-Command -Name Invoke-BowerManagementRequest -ErrorAction SilentlyContinue
    if (-not $request) {
        throw [System.InvalidOperationException]::new(
            'Test-BowerPrivacyProfile -Remote needs Bower.Management: Import-Module Bower.Management, then run Connect-BowerManagement.')
    }

    if ($Path -and $Content) {
        throw [System.ArgumentException]::new('Use -Path or -Content, not both.')
    }
    $text = if ($Path) {
        $existingPath = Resolve-BowerExistingFile -Path $Path -Name 'Privacy profile'
        $maxRaw = 262144 + 3
        $stream = [System.IO.File]::Open($existingPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
        try {
            if ($stream.CanSeek -and $stream.Length -gt $maxRaw) {
                throw [System.ArgumentException]::new('Privacy profile file exceeds the 256 KiB limit.')
            }
            $buffer = [byte[]]::new($maxRaw + 1)
            $totalRead = 0
            while ($totalRead -lt $buffer.Length) {
                $read = $stream.Read($buffer, $totalRead, $buffer.Length - $totalRead)
                if ($read -eq 0) {
                    break
                }
                $totalRead += $read
            }
            if ($totalRead -gt $maxRaw) {
                throw [System.ArgumentException]::new('Privacy profile file exceeds the 256 KiB limit.')
            }
        }
        finally {
            $stream.Dispose()
        }
        $offset = if ($totalRead -ge 3 -and $buffer[0] -eq 0xEF -and $buffer[1] -eq 0xBB -and $buffer[2] -eq 0xBF) { 3 } else { 0 }
        if (($totalRead - $offset) -gt 262144) {
            throw [System.ArgumentException]::new('Privacy profile file exceeds the 256 KiB limit.')
        }
        $strictUtf8 = [System.Text.UTF8Encoding]::new($false, $true)
        try {
            $decoded = $strictUtf8.GetString($buffer, $offset, $totalRead - $offset)
        }
        catch [System.Text.DecoderFallbackException] {
            throw [System.ArgumentException]::new('Privacy profile file must be valid UTF-8 text.')
        }
        if ([string]::IsNullOrWhiteSpace($decoded)) {
            throw [System.ArgumentException]::new('Privacy profile content is required (-Path or -Content).')
        }
        $decoded
    }
    elseif ($null -ne $Content) {
        $normalizedContent = $Content.TrimStart([char]0xFEFF)
        if ([string]::IsNullOrWhiteSpace($normalizedContent)) {
            throw [System.ArgumentException]::new('Privacy profile content is required (-Path or -Content).')
        }
        if (Test-BowerCliHasUnpairedSurrogate -Value $normalizedContent) {
            throw [System.ArgumentException]::new('Privacy profile content must not contain unpaired UTF-16 surrogates.')
        }
        if ([System.Text.Encoding]::UTF8.GetByteCount($normalizedContent) -gt 262144) {
            throw [System.ArgumentException]::new('Privacy profile content exceeds the 256 KiB limit.')
        }
        $normalizedContent
    }
    else {
        throw [System.ArgumentException]::new('Privacy profile content is required (-Path or -Content).')
    }

    & $request -Method POST -Path '/privacy-profiles/validate' -Body @{ content = $text } -ErrorAction Stop
}

function ConvertTo-BowerNormalizedFieldName {
    <#
    Mirrors PrivacyEngine.NormalizeFieldName: keep char.IsLetterOrDigit characters, each
    lower-cased with char.ToLowerInvariant.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Name
    )

    $builder = [System.Text.StringBuilder]::new($Name.Length)
    foreach ($character in $Name.ToCharArray()) {
        if ([char]::IsLetterOrDigit($character)) {
            $null = $builder.Append([char]::ToLowerInvariant($character))
        }
    }
    $builder.ToString()
}
