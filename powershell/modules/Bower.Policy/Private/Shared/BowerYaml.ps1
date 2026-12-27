# Shared by Bower.Privacy and Bower.Policy. Keep both copies byte-identical
# (powershell/tests/Repository.Tests.ps1 enforces it).

function ConvertTo-BowerYamlScalar {
    <#
    Quotes a string as a YAML scalar. Plain printable text uses single quotes (only ''
    needs escaping, so regex backslashes stay literal). Text with control characters uses
    double quotes with escapes.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Value
    )

    for ($index = 0; $index -lt $Value.Length; $index++) {
        $current = $Value[$index]
        if ([char]::IsHighSurrogate($current)) {
            if ($index + 1 -ge $Value.Length -or -not [char]::IsLowSurrogate($Value[$index + 1])) {
                throw [System.ArgumentException]::new('YAML scalar value cannot contain unpaired UTF-16 surrogates.')
            }
            $index++
        }
        elseif ([char]::IsLowSurrogate($current)) {
            throw [System.ArgumentException]::new('YAML scalar value cannot contain unpaired UTF-16 surrogates.')
        }
    }

    if ($Value -notmatch '[\x00-\x1F\x7F-\x9F\u2028\u2029]') {
        return "'" + $Value.Replace("'", "''") + "'"
    }

    $builder = [System.Text.StringBuilder]::new('"')
    foreach ($character in $Value.ToCharArray()) {
        $code = [int]$character
        $escaped = switch ($code) {
            0x5C { '\\' }
            0x22 { '\"' }
            0x0A { '\n' }
            0x0D { '\r' }
            0x09 { '\t' }
            default {
                if ($code -lt 0x20 -or ($code -ge 0x7F -and $code -le 0x9F) -or $code -eq 0x2028 -or $code -eq 0x2029) {
                    '\u{0:X4}' -f $code
                }
                else {
                    [string]$character
                }
            }
        }
        $null = $builder.Append($escaped)
    }
    $null = $builder.Append('"')
    $builder.ToString()
}
