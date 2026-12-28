# Module-scoped connection state. The access token lives only here, as a SecureString,
# for the lifetime of the session (or until Disconnect-BowerManagement). It is never
# written to disk, returned from a command, or included in verbose/debug output.
$script:BowerManagementConnection = $null

function Get-BowerManagementAccessToken {
    [CmdletBinding()]
    [OutputType([securestring])]
    param(
        [Parameter(Mandatory)]
        [hashtable] $Connection
    )

    if (-not (Test-BowerTokenFresh -Token $Connection.Auth)) {
        switch ($Connection.AuthenticationMethod) {
            'AzAccounts' {
                $Connection.Auth = Get-BowerAzAccessToken -ResourceUrl $Connection.Audience -TenantId $Connection.TenantId
            }
            'TokenProvider' {
                $Connection.Auth = Invoke-BowerTokenProvider -TokenProvider $Connection.TokenProvider
            }
            default {
                throw [System.InvalidOperationException]::new('The Bower management access token has expired. Run Connect-BowerManagement again.')
            }
        }
    }
    $Connection.Auth.Token
}

function ConvertTo-BowerPathSegment {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $Value
    )

    [uri]::EscapeDataString($Value)
}

function Get-BowerManagementErrorCategory {
    [CmdletBinding()]
    [OutputType([System.Management.Automation.ErrorCategory])]
    param(
        [Parameter(Mandatory)]
        [int] $StatusCode
    )

    switch ($StatusCode) {
        400 { 'InvalidArgument' }
        401 { 'AuthenticationError' }
        403 { 'PermissionDenied' }
        404 { 'ObjectNotFound' }
        409 { 'ResourceExists' }
        default { 'InvalidOperation' }
    }
}

function Invoke-BowerManagementApi {
    <#
    Calls the management API relative to /api with the session token. Returns the parsed
    response body; throws an ErrorRecord whose message carries the API `error` text.
    GET requests retry on 429/503; POST requests retry on 429 only, because a 503 may
    arrive after the server acted.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [ValidateSet('GET', 'POST')]
        [string] $Method = 'GET',

        [Parameter(Mandatory)]
        [ValidatePattern('^/[A-Za-z0-9._~%/-]*\z')]
        [string] $Path,

        [AllowNull()]
        [object] $Body,

        [System.Collections.IDictionary] $Query,

        [ValidateRange(0, 10)]
        [int] $MaximumRetryCount = 3,

        [ValidateRange(1, 300)]
        [int] $MaximumRetryDelaySeconds = 30
    )

    $connection = $script:BowerManagementConnection
    if ($null -eq $connection) {
        throw [System.Management.Automation.ErrorRecord]::new(
            [System.InvalidOperationException]::new('Not connected to Bower management. Run Connect-BowerManagement first.'),
            'BowerManagementNotConnected', 'ConnectionError', $null)
    }
    $candidate = $Path
    $settled = $false
    for ($pass = 0; $pass -le 4; $pass++) {
        if ($candidate -match '%(?![0-9A-Fa-f]{2})') {
            throw [System.ArgumentException]::new('Path contains invalid percent-encoding.')
        }
        if ($candidate -match '(^|[\\/])\.\.?([\\/]|$)') {
            throw [System.ArgumentException]::new('Path must not contain dot segments.')
        }
        if ($candidate -match '[\x00-\x1F\x7F-\x9F]') {
            throw [System.ArgumentException]::new('Path must not contain control characters.')
        }
        if (Test-BowerHasUnpairedSurrogate -Value $candidate) {
            throw [System.ArgumentException]::new('Path must not contain unpaired UTF-16 surrogates.')
        }
        if ($candidate -match '//' -or $candidate -match '\\') {
            throw [System.ArgumentException]::new('Path must not contain empty segments or backslashes.')
        }
        $next = [uri]::UnescapeDataString($candidate)
        if ($next -ceq $candidate) {
            $settled = $true
            break
        }
        $candidate = $next
    }
    if (-not $settled) {
        throw [System.ArgumentException]::new('Path contains excessive percent-encoding.')
    }

    $builder = [System.UriBuilder]::new($connection.Endpoint)
    $builder.Path = ($builder.Path.TrimEnd('/') + '/api' + $Path)
    if ($Query -and $Query.Count -gt 0) {
        $pairs = foreach ($key in $Query.Keys) {
            $keyText = [string]$key
            $valueText = [string]$Query[$key]
            if ($keyText -match '[\x00-\x1F\x7F-\x9F]' -or $valueText -match '[\x00-\x1F\x7F-\x9F]') {
                throw [System.ArgumentException]::new('Query parameters must not contain control characters.')
            }
            if ((Test-BowerHasUnpairedSurrogate -Value $keyText) -or (Test-BowerHasUnpairedSurrogate -Value $valueText)) {
                throw [System.ArgumentException]::new('Query parameters must not contain unpaired UTF-16 surrogates.')
            }
            '{0}={1}' -f [uri]::EscapeDataString($keyText), [uri]::EscapeDataString($valueText)
        }
        $builder.Query = (@($pairs) -join '&')
    }
    $uri = $builder.Uri

    $request = @{
        Method                   = $Method
        Uri                      = $uri
        Token                    = Get-BowerManagementAccessToken -Connection $connection
        MaximumRetryCount        = $MaximumRetryCount
        MaximumRetryDelaySeconds = $MaximumRetryDelaySeconds
        RetryStatusCode          = if ($Method -eq 'GET') { @(429, 503) } else { @(429) }
    }
    if ($null -ne $Body) {
        $request.Body = if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Depth 16 -Compress }
    }

    $response = Invoke-BowerHttpRequest @request
    if ($response.Succeeded) {
        return $response.Content
    }

    $status = [int]$response.StatusCode
    $hint = switch ($status) {
        401 { ' Run Connect-BowerManagement again.' }
        403 { ' Your Bower app role does not allow this operation.' }
        default { '' }
    }
    throw [System.Management.Automation.ErrorRecord]::new(
        [System.InvalidOperationException]::new("Bower management API $Method /api$Path failed: $($response.Message)$hint"),
        "BowerManagementApi$status",
        (Get-BowerManagementErrorCategory -StatusCode $status),
        "/api$Path")
}

function Add-BowerTypeName {
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(ValueFromPipeline)]
        [AllowNull()]
        [object] $InputObject,

        [Parameter(Mandatory)]
        [string] $TypeName
    )

    process {
        if ($InputObject -is [System.Management.Automation.PSCustomObject]) {
            $InputObject.PSObject.TypeNames.Insert(0, $TypeName)
        }
        $InputObject
    }
}

function Assert-BowerReason {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Reason,

        [string] $Name = 'Reason'
    )

    if ([string]::IsNullOrWhiteSpace($Reason) -or $Reason.Trim().Length -gt 500 -or $Reason -match '[\x00-\x1F\x7F-\x9F]') {
        throw [System.ArgumentException]::new("$Name must be 1-500 characters without control characters.")
    }
    if (Test-BowerHasUnpairedSurrogate -Value $Reason) {
        throw [System.ArgumentException]::new("$Name must not contain unpaired UTF-16 surrogates.")
    }
}

function Read-BowerProfileContent {
    <# Reads a privacy profile from -Path or -Content (exactly one), as UTF-8 text. #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [string] $Path,

        [string] $Content
    )

    if ($Path -and $Content) {
        throw [System.ArgumentException]::new('Use -Path or -Content, not both.')
    }
    if ($Path) {
        if ($Path -match '[\x00-\x1F\x7F-\x9F]' -or (Test-BowerHasUnpairedSurrogate -Value $Path)) {
            throw [System.ArgumentException]::new('Privacy profile path must not contain control characters or unpaired UTF-16 surrogates.')
        }
        $resolved = Resolve-Path -LiteralPath $Path -ErrorAction Stop
        if (-not (Test-Path -LiteralPath $resolved.ProviderPath -PathType Leaf)) {
            throw [System.IO.FileNotFoundException]::new("Privacy profile '$Path' was not found.")
        }
        $maxRaw = 262144 + 3
        $stream = [System.IO.File]::Open($resolved.ProviderPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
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
            $text = $strictUtf8.GetString($buffer, $offset, $totalRead - $offset)
        }
        catch [System.Text.DecoderFallbackException] {
            throw [System.ArgumentException]::new('Privacy profile file must be valid UTF-8 text.')
        }
        if ([string]::IsNullOrWhiteSpace($text)) {
            throw [System.ArgumentException]::new('Privacy profile content is required (-Path or -Content).')
        }
        return $text
    }
    $normalizedContent = if ($null -eq $Content) { $null } else { $Content.TrimStart([char]0xFEFF) }
    if ([string]::IsNullOrWhiteSpace($normalizedContent)) {
        throw [System.ArgumentException]::new('Privacy profile content is required (-Path or -Content).')
    }
    if (Test-BowerHasUnpairedSurrogate -Value $normalizedContent) {
        throw [System.ArgumentException]::new('Privacy profile content must not contain unpaired UTF-16 surrogates.')
    }
    if ([System.Text.Encoding]::UTF8.GetByteCount($normalizedContent) -gt 262144) {
        throw [System.ArgumentException]::new('Privacy profile content exceeds the 256 KiB limit.')
    }
    $normalizedContent
}
