function Invoke-BowerGraphCommand {
    <#
    Runs one Microsoft Graph PowerShell command by name with splatted parameters. Kept
    separate so tests can mock it; the module never calls Graph any other way.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Get-MgContext', 'New-MgApplication', 'Update-MgApplication', 'New-MgServicePrincipal')]
        [string] $Name,

        [hashtable] $Parameters = @{}
    )

    $command = Get-Command -Name $Name -ErrorAction SilentlyContinue
    if (-not $command) {
        $module = if ($Name -eq 'Get-MgContext') { 'Microsoft.Graph.Authentication' } else { 'Microsoft.Graph.Applications' }
        Import-Module -Name $module -ErrorAction SilentlyContinue -Verbose:$false
        $command = Get-Command -Name $Name -ErrorAction SilentlyContinue
    }
    if (-not $command) {
        throw [System.InvalidOperationException]::new(
            "$Name is not available. Install Microsoft.Graph.Applications (Install-Module Microsoft.Graph.Applications -Scope CurrentUser) and run Connect-MgGraph -Scopes Application.ReadWrite.All.")
    }
    & $command @Parameters -ErrorAction Stop
}

function Read-BowerEntraManifest {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [string] $Path
    )

    $fileInfo = [System.IO.FileInfo]::new($Path)
    if (-not $fileInfo.Exists) {
        throw [System.IO.FileNotFoundException]::new("Manifest '$Path' was not found.")
    }
    if ($fileInfo.Length -gt (1048576 + 3)) {
        throw [System.ArgumentException]::new("Manifest '$Path' exceeds the 1 MiB limit.")
    }
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $offset = if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { 3 } else { 0 }
    if (($bytes.Length - $offset) -gt 1048576) {
        throw [System.ArgumentException]::new("Manifest '$Path' exceeds the 1 MiB limit.")
    }
    $strictUtf8 = [System.Text.UTF8Encoding]::new($false, $true)
    $manifest = $strictUtf8.GetString($bytes, $offset, $bytes.Length - $offset) | ConvertFrom-Json -AsHashtable -Depth 32 -ErrorAction Stop
    if ($manifest -isnot [System.Collections.IDictionary]) {
        throw [System.InvalidOperationException]::new("Manifest '$Path' must contain a JSON object.")
    }
    foreach ($forbidden in 'passwordCredentials', 'keyCredentials') {
        if ($manifest.ContainsKey($forbidden) -and @($manifest[$forbidden]).Count -gt 0) {
            throw [System.InvalidOperationException]::new("Manifest '$Path' contains $forbidden; Bower app registrations never carry client secrets or certificates.")
        }
    }
    if ($manifest['signInAudience'] -ne 'AzureADMyOrg') {
        throw [System.InvalidOperationException]::new("Manifest '$Path' must be single-tenant (signInAudience AzureADMyOrg).")
    }
    $manifest
}
