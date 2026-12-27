# Shared by Bower.Events and Bower.Management. Keep both copies byte-identical
# (powershell/tests/Repository.Tests.ps1 enforces it).
#
# Bearer tokens are passed to Invoke-RestMethod as SecureString (-Authentication Bearer
# -Token), so they never appear in a header dictionary, verbose or debug output.
# TLS certificate validation is never disabled.

function Test-BowerHasUnpairedSurrogate {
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

function ConvertTo-BowerSanitisedText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $Value,

        [Parameter(Mandatory)]
        [int] $MaximumLength
    )

    if ([string]::IsNullOrEmpty($Value)) {
        return [string]::Empty
    }
    $builder = [System.Text.StringBuilder]::new($Value.Length)
    for ($index = 0; $index -lt $Value.Length; $index++) {
        $current = $Value[$index]
        if ([char]::IsHighSurrogate($current)) {
            if ($index + 1 -lt $Value.Length -and [char]::IsLowSurrogate($Value[$index + 1])) {
                $null = $builder.Append($current)
                $null = $builder.Append($Value[$index + 1])
                $index++
            }
        }
        elseif (-not [char]::IsLowSurrogate($current)) {
            $null = $builder.Append($current)
        }
    }
    $clean = $builder.ToString()
    if ($clean.Length -le $MaximumLength) {
        return $clean
    }
    $cut = $MaximumLength
    if ($cut -gt 0 -and [char]::IsHighSurrogate($clean[$cut - 1])) {
        $cut--
    }
    $clean.Substring(0, $cut) + '...'
}

function Assert-BowerAuthIdentifier {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $Value,

        [Parameter(Mandatory)]
        [string] $Name
    )

    if ([string]::IsNullOrWhiteSpace($Value)) {
        throw [System.ArgumentException]::new("$Name must not be empty or whitespace.")
    }
    if ($Value -match '[\s\x00-\x1F\x7F-\x9F]') {
        throw [System.ArgumentException]::new("$Name must not contain whitespace or control characters.")
    }
    if (Test-BowerHasUnpairedSurrogate -Value $Value) {
        throw [System.ArgumentException]::new("$Name must not contain unpaired UTF-16 surrogates.")
    }
}

function Test-BowerLoopbackUri {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [uri] $Uri
    )

    $Uri.IsAbsoluteUri -and $Uri.IsLoopback
}

function Assert-BowerTransportUri {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [uri] $Uri,

        [string] $Name = 'Uri'
    )

    if ($null -eq $Uri -or -not $Uri.IsAbsoluteUri -or [string]::IsNullOrWhiteSpace($Uri.Host)) {
        throw [System.ArgumentException]::new("$Name must be an absolute http(s) URI with a host.")
    }
    if ($Uri.OriginalString -match '[\x00-\x1F\x7F-\x9F]') {
        throw [System.ArgumentException]::new("$Name must not contain control characters.")
    }
    if (Test-BowerHasUnpairedSurrogate -Value $Uri.OriginalString) {
        throw [System.ArgumentException]::new("$Name must not contain unpaired UTF-16 surrogates.")
    }
    if ($Uri.UserInfo) {
        throw [System.ArgumentException]::new("$Name must not contain credentials.")
    }
    if ($Uri.Query -or $Uri.Fragment) {
        throw [System.ArgumentException]::new("$Name must not contain a query string or fragment.")
    }
    if ($Uri.Scheme -eq 'https') {
        return
    }
    if ($Uri.Scheme -eq 'http' -and (Test-BowerLoopbackUri -Uri $Uri)) {
        return
    }
    throw [System.ArgumentException]::new("$Name must use https; plain http is allowed only for loopback hosts.")
}

function Get-BowerHttpStatusCode {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.ErrorRecord] $ErrorRecord
    )

    $response = $ErrorRecord.Exception.Response
    if ($null -ne $response -and $null -ne $response.StatusCode) {
        return [int]$response.StatusCode
    }
    $null
}

function Get-BowerRetryDelay {
    <#
    Seconds to wait before the next attempt: Retry-After (delta or date) when present,
    otherwise exponential backoff (1, 2, 4, ...). Always clamped to [0, MaximumSeconds].
    #>
    [CmdletBinding()]
    [OutputType([double])]
    param(
        [AllowNull()]
        [System.Management.Automation.ErrorRecord] $ErrorRecord,

        [Parameter(Mandatory)]
        [int] $Attempt,

        [Parameter(Mandatory)]
        [int] $MaximumSeconds
    )

    $seconds = [math]::Pow(2, $Attempt)
    $retryAfter = $null
    if ($null -ne $ErrorRecord -and $null -ne $ErrorRecord.Exception.Response) {
        $retryAfter = $ErrorRecord.Exception.Response.Headers.RetryAfter
    }
    if ($null -ne $retryAfter) {
        if ($null -ne $retryAfter.Delta) {
            $seconds = $retryAfter.Delta.TotalSeconds
        }
        elseif ($null -ne $retryAfter.Date) {
            $seconds = ($retryAfter.Date - [datetimeoffset]::UtcNow).TotalSeconds
        }
    }

    if ([double]::IsNaN($seconds)) {
        $seconds = $MaximumSeconds
    }
    [math]::Min([math]::Max($seconds, 0), $MaximumSeconds)
}

function Wait-BowerRetryDelay {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [double] $Seconds
    )

    $bounded = if (-not [double]::IsFinite($Seconds)) { 0 } else { [math]::Min([math]::Max($Seconds, 0), 3600) }
    Start-Sleep -Milliseconds ([int][math]::Ceiling($bounded * 1000))
}

function Get-BowerApiErrorMessage {
    <#
    Builds a metadata-only message from an API error body: Bower `error`, ASP.NET
    validation `errors`, collector `reasons`, or problem `title`. Non-JSON bodies are not
    echoed, because they may be proxy pages or carry request detail.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [int] $StatusCode,

        [AllowNull()]
        [AllowEmptyString()]
        [string] $Body
    )

    $detail = $null
    $json = $null
    $normalizedBody = if ($null -eq $Body) { $null } else { $Body.TrimStart([char]0xFEFF) }
    if (-not [string]::IsNullOrWhiteSpace($normalizedBody) -and $normalizedBody.Length -le 65536) {
        try {
            $json = $normalizedBody | ConvertFrom-Json -Depth 16 -ErrorAction Stop
        }
        catch {
            $json = $null
        }
    }

    if ($json -is [System.Management.Automation.PSCustomObject]) {
        $names = @($json.PSObject.Properties.Name)
        if ($names -contains 'error' -and $json.error -is [string]) {
            $detail = $json.error
        }
        elseif ($names -contains 'errors' -and $json.errors -is [System.Management.Automation.PSCustomObject]) {
            $detail = @(
                foreach ($property in $json.errors.PSObject.Properties) {
                    '{0}: {1}' -f $property.Name, (@($property.Value) -join ' ')
                }
            ) -join '; '
        }
        elseif ($names -contains 'reasons' -and @($json.reasons).Count -gt 0) {
            $detail = @($json.reasons) -join ', '
        }
        elseif ($names -contains 'title' -and $json.title -is [string]) {
            $detail = $json.title
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($detail)) {
        $detail = $detail -replace '(?:\x1B\[|\x9B)[0-9;?]*[ -/]*[@-~]', ''
        $detail = ($detail -replace '[\x00-\x1F\x7F-\x9F]+', ' ').Trim()
        $detail = (ConvertTo-BowerSanitisedText -Value $detail -MaximumLength 500).Trim()
        if ([string]::IsNullOrWhiteSpace($detail)) {
            $detail = $null
        }
    }
    else {
        $detail = $null
    }

    $reason = [System.Net.HttpStatusCode]$StatusCode
    if ($detail) {
        "HTTP $StatusCode ($reason): $detail"
    }
    else {
        "HTTP $StatusCode ($reason)."
    }
}

function Invoke-BowerHttpRequest {
    <#
    Sends one JSON request with bounded retry on the configured status codes (429/503 by
    default), honouring Retry-After. Returns { Succeeded, StatusCode, Content, Body,
    Message, Attempts }. Throws only when no HTTP response was received.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('GET', 'POST')]
        [string] $Method,

        [Parameter(Mandatory)]
        [uri] $Uri,

        [AllowNull()]
        [object] $Body,

        [AllowNull()]
        [securestring] $Token,

        # Returns extra headers per attempt (for example a fresh SigV4 signature).
        [scriptblock] $HeaderFactory,

        [hashtable] $HeaderFactoryArgument = @{},

        [string] $ContentType = 'application/json; charset=utf-8',

        [ValidateRange(0, 10)]
        [int] $MaximumRetryCount = 4,

        [ValidateRange(1, 300)]
        [int] $MaximumRetryDelaySeconds = 60,

        [int[]] $RetryStatusCode = @(429, 503),

        [ValidateRange(1, 600)]
        [int] $TimeoutSec = 100
    )

    $attempt = 0
    while ($true) {
        $request = @{
            Method             = $Method
            Uri                = $Uri
            MaximumRedirection = 0
            TimeoutSec         = $TimeoutSec
            ErrorAction        = 'Stop'
            Verbose            = $false
            Debug              = $false
        }
        if ($Uri.Scheme -ne 'https' -or (Test-BowerLoopbackUri -Uri $Uri)) {
            $request.NoProxy = $true
        }
        if ($null -ne $Body) {
            $request.Body = $Body
            $request.ContentType = $ContentType
        }
        if ($null -ne $Token) {
            $request.Authentication = 'Bearer'
            $request.Token = $Token
            if ($Uri.Scheme -eq 'http' -and (Test-BowerLoopbackUri -Uri $Uri)) {
                $request.AllowUnencryptedAuthentication = $true
            }
        }
        if ($HeaderFactory) {
            $request.Headers = & $HeaderFactory @HeaderFactoryArgument
        }

        Write-Verbose ('{0} {1} (attempt {2})' -f $Method, $Uri.GetLeftPart([System.UriPartial]::Path), ($attempt + 1))
        try {
            $content = Invoke-RestMethod @request
            return [pscustomobject]@{
                Succeeded  = $true
                StatusCode = $null
                Content    = $content
                Body       = $null
                Message    = $null
                Attempts   = $attempt + 1
            }
        }
        catch {
            $status = Get-BowerHttpStatusCode -ErrorRecord $_
            if ($null -eq $status) {
                throw
            }

            $responseBody = if ($_.ErrorDetails) { $_.ErrorDetails.Message } else { $null }
            if ($RetryStatusCode -contains $status -and $attempt -lt $MaximumRetryCount) {
                $delay = Get-BowerRetryDelay -ErrorRecord $_ -Attempt $attempt -MaximumSeconds $MaximumRetryDelaySeconds
                Write-Verbose ('HTTP {0}; retrying in {1:N1} s ({2} of {3} retries).' -f $status, $delay, ($attempt + 1), $MaximumRetryCount)
                Wait-BowerRetryDelay -Seconds $delay
                $attempt++
                continue
            }

            return [pscustomobject]@{
                Succeeded  = $false
                StatusCode = $status
                Content    = $null
                Body       = $responseBody
                Message    = Get-BowerApiErrorMessage -StatusCode $status -Body $responseBody
                Attempts   = $attempt + 1
            }
        }
    }
}
