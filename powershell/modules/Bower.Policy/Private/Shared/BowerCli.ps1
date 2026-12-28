# Shared by Bower.Privacy, Bower.Policy and Bower.Deployment. Keep every copy byte-identical
# (powershell/tests/Repository.Tests.ps1 enforces it). Every external CLI call goes
# through Invoke-BowerCli so tests can mock it; tests never run real cloud CLIs.

function Resolve-BowerCliPath {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $Name,

        [string] $Path
    )

    if ($Path) {
        if ($Path -match '[\x00-\x1F\x7F-\x9F]' -or (Test-BowerCliHasUnpairedSurrogate -Value $Path)) {
            throw [System.ArgumentException]::new("'$Name' path must not contain control characters or unpaired UTF-16 surrogates.")
        }
        $resolved = Resolve-Path -LiteralPath $Path -ErrorAction SilentlyContinue
        if (-not $resolved -or -not (Test-Path -LiteralPath $resolved.ProviderPath -PathType Leaf)) {
            throw [System.IO.FileNotFoundException]::new("'$Path' was not found.")
        }
        return $resolved.ProviderPath
    }

    $command = Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $command) {
        throw [System.Management.Automation.CommandNotFoundException]::new("'$Name' was not found on PATH. Install it or pass its path.")
    }
    $command.Source
}

function Invoke-BowerCli {
    <#
    Runs an external command with an argument array (no shell, no string evaluation) and
    returns { ExitCode; StdOut; StdErr }. Arguments must never contain secrets.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string] $FilePath,

        [string[]] $ArgumentList = @()
    )

    $PSNativeCommandUseErrorActionPreference = $false
    Write-Verbose ('Running {0} {1}' -f [System.IO.Path]::GetFileName($FilePath), ($ArgumentList -join ' '))
    $output = & $FilePath @ArgumentList 2>&1
    $exitCode = $LASTEXITCODE

    $stdout = [System.Collections.Generic.List[string]]::new()
    $stderr = [System.Collections.Generic.List[string]]::new()
    foreach ($line in $output) {
        if ($line -is [System.Management.Automation.ErrorRecord]) {
            $stderr.Add($line.ToString())
        }
        else {
            $stdout.Add([string]$line)
        }
    }

    [pscustomobject]@{
        ExitCode = $exitCode
        StdOut   = $stdout -join [System.Environment]::NewLine
        StdErr   = $stderr -join [System.Environment]::NewLine
    }
}

function Test-BowerCliHasUnpairedSurrogate {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $Value
    )

    if ([string]::IsNullOrEmpty($Value)) {
        return $false
    }
    for ($index = 0; $index -lt $Value.Length; $index++) {
        $current = $Value[$index]
        if ([char]::IsHighSurrogate($current)) {
            if ($index + 1 -ge $Value.Length -or -not [char]::IsLowSurrogate($Value[$index + 1])) {
                return $true
            }
            $index++
        }
        elseif ([char]::IsLowSurrogate($current)) {
            return $true
        }
    }
    $false
}

function Get-BowerCliErrorText {
    <# First lines of stderr, bounded, for error messages. #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $Text
    )

    if ([string]::IsNullOrWhiteSpace($Text)) {
        return 'no error output'
    }
    $cleaned = $Text -replace '(?:\x1B\[|\x9B)[0-9;?]*[ -/]*[@-~]', ''
    $trimmed = ($cleaned -replace '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]+', ' ').Trim()
    $builder = [System.Text.StringBuilder]::new($trimmed.Length)
    for ($index = 0; $index -lt $trimmed.Length; $index++) {
        $current = $trimmed[$index]
        if ([char]::IsHighSurrogate($current)) {
            if ($index + 1 -lt $trimmed.Length -and [char]::IsLowSurrogate($trimmed[$index + 1])) {
                $null = $builder.Append($current)
                $null = $builder.Append($trimmed[$index + 1])
                $index++
            }
        }
        elseif (-not [char]::IsLowSurrogate($current)) {
            $null = $builder.Append($current)
        }
    }
    $trimmed = $builder.ToString().Trim()
    if ([string]::IsNullOrWhiteSpace($trimmed)) {
        return 'no error output'
    }
    if ($trimmed.Length -gt 1000) {
        $cut = 1000
        if ([char]::IsHighSurrogate($trimmed[$cut - 1])) {
            $cut--
        }
        $trimmed = $trimmed.Substring(0, $cut) + '...'
    }
    $trimmed
}
