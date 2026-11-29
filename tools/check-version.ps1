<#
.SYNOPSIS
    Verifies that the root VERSION file is the single source of truth (SSOT)
    for every product manifest in the repository.

.DESCRIPTION
    Compares the trimmed contents of VERSION against:

        frontend/package.json        -> version
        src-tauri/tauri.conf.json    -> version
        src-tauri/Cargo.toml         -> [package].version
        wails.json                   -> info.productVersion   (legacy, optional)

    wails.json is a retired legacy manifest: it is validated only while the file
    still exists, and reported as skipped once the Wails build is gone. The M3
    retirement therefore needs no change to this gate.

    The Cargo.toml lookup is section aware: only the [package] table can supply
    the crate version, so a `version = "..."` line in [dependencies],
    [build-dependencies], or a nested dependency table can neither mask a real
    mismatch nor produce a false pass.

    Prints one aligned row per manifest plus actionable diagnostics, and exits
    with a non-zero status when any manifest fails the check.

.PARAMETER Root
    Repository root to check. Defaults to the parent of this script's folder.

.PARAMETER SelfTest
    Exercises the checker against temporary fixtures, including the Cargo.toml
    dependency decoys this gate exists to catch, instead of the repository.

.EXAMPLE
    pwsh -File tools/check-version.ps1

.EXAMPLE
    pwsh -File tools/check-version.ps1 -SelfTest
#>
[CmdletBinding()]
param(
    [string]$Root,
    [switch]$SelfTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# SemVer 2.0.0 as this repository uses it: MAJOR.MINOR.PATCH plus optional
# pre-release and build metadata. A malformed VERSION is a gate failure, because
# every manifest below would then agree on a version no release can be tagged.
$script:SemVerPattern = '^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$'

# Uniform read result: exactly one of Value or Problem is set. `Problem` rather
# than `Error` keeps the name unambiguous next to PowerShell common parameters.
# The parameters stay untyped: `[string]` coerces `$null` to `''`, which would
# make "no problem" indistinguishable from "an empty problem".
function New-VersionRead {
    param(
        $Value,
        $Problem
    )

    [pscustomobject]@{ Value = $Value; Problem = $Problem }
}

# Reads a dotted field path out of a JSON manifest.
function Get-JsonManifestValue {
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory)][string[]]$Field
    )

    $label = $Field -join '.'

    if ($Text.Trim().Length -eq 0) {
        return New-VersionRead -Problem 'the file is empty'
    }

    try {
        $document = $Text | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        return New-VersionRead -Problem "not valid JSON: $($_.Exception.Message)"
    }

    $node = $document
    foreach ($name in $Field) {
        if ($null -eq $node) {
            return New-VersionRead -Problem "'$label' is missing"
        }
        $property = $node.PSObject.Properties[$name]
        if ($null -eq $property) {
            return New-VersionRead -Problem "'$label' is missing"
        }
        $node = $property.Value
    }

    if ($node -isnot [string]) {
        return New-VersionRead -Problem "'$label' must be a string, found '$node'"
    }
    if ([string]::IsNullOrWhiteSpace($node)) {
        return New-VersionRead -Problem "'$label' is empty"
    }

    New-VersionRead -Value $node.Trim()
}

# Decodes the TOML value token on the right of `version = ...`.
function ConvertFrom-TomlVersionValue {
    param([AllowEmptyString()][string]$Raw)

    $text = $Raw.Trim()
    if ($text.Length -eq 0) {
        return New-VersionRead -Problem 'has no value'
    }

    if ($text.StartsWith('"')) {
        $builder = [System.Text.StringBuilder]::new()
        $index = 1
        $closed = $false
        while ($index -lt $text.Length) {
            $character = $text[$index]
            if ($character -eq '\') {
                if ($index + 1 -ge $text.Length) { break }
                $index++
                $escape = $text[$index]
                if ($escape -ne '"' -and $escape -ne '\') {
                    return New-VersionRead -Problem "uses the unsupported escape sequence '\$escape'"
                }
                [void]$builder.Append($escape)
            }
            elseif ($character -eq '"') {
                $closed = $true
                break
            }
            else {
                [void]$builder.Append($character)
            }
            $index++
        }
        if (-not $closed) {
            return New-VersionRead -Problem 'has an unterminated basic string'
        }
        $remainder = $text.Substring($index + 1).Trim()
        if ($remainder.Length -gt 0 -and -not $remainder.StartsWith('#')) {
            return New-VersionRead -Problem "has unexpected trailing content '$remainder'"
        }
        return New-VersionRead -Value $builder.ToString()
    }

    if ($text.StartsWith("'")) {
        $end = $text.IndexOf("'", 1)
        if ($end -lt 0) {
            return New-VersionRead -Problem 'has an unterminated literal string'
        }
        $remainder = $text.Substring($end + 1).Trim()
        if ($remainder.Length -gt 0 -and -not $remainder.StartsWith('#')) {
            return New-VersionRead -Problem "has unexpected trailing content '$remainder'"
        }
        return New-VersionRead -Value $text.Substring(1, $end - 1)
    }

    $comment = $text.IndexOf('#')
    $bare = if ($comment -ge 0) { $text.Substring(0, $comment) } else { $text }
    $bare = $bare.Trim()

    if ($bare -eq 'true' -or $bare -eq 'false') {
        return New-VersionRead -Problem "is the boolean '$bare'; a version must be a quoted string"
    }
    if ($bare.StartsWith('{')) {
        return New-VersionRead -Problem 'is an inline table; a version must be a quoted string'
    }

    New-VersionRead -Problem "is not a quoted string ('$bare')"
}

# Extracts `[package].version` from Cargo.toml, ignoring every other table.
function Get-CargoPackageVersion {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)

    $section = ''
    $value = $null
    $valueLine = 0
    $inheritanceProblem = $null
    $lineNumber = 0

    foreach ($line in $Text -split '\r?\n') {
        $lineNumber++
        $line = $line.Trim()
        if ($line.Length -eq 0 -or $line.StartsWith('#')) {
            continue
        }

        # Table headers first: they decide which table the next keys belong to.
        # A trailing comment is legal TOML and must not hide the header, or the
        # keys below it would be attributed to the previous table.
        $arrayHeader = [regex]::Match($line, '^\[\[(?<name>[^\[\]]+)\]\]\s*(?:#.*)?$')
        if ($arrayHeader.Success) {
            $section = $arrayHeader.Groups['name'].Value.Trim()
            continue
        }

        $tableHeader = [regex]::Match($line, '^\[(?<name>[^\[\]]+)\]\s*(?:#.*)?$')
        if ($tableHeader.Success) {
            $section = $tableHeader.Groups['name'].Value.Trim()
            continue
        }

        $assignment = [regex]::Match($line, '^(?<key>[A-Za-z0-9_\-\.]+)\s*=\s*(?<value>.*)$')
        if (-not $assignment.Success) {
            continue
        }

        $key = $assignment.Groups['key'].Value
        $rawValue = $assignment.Groups['value'].Value
        $namesCrateVersion = (($section -eq '') -and ($key -eq 'package.version')) -or (($section -eq 'package') -and ($key -eq 'version'))

        if (-not $namesCrateVersion) {
            if (($section -eq 'package') -and ($key -eq 'version.workspace') -and $null -eq $inheritanceProblem) {
                $inheritanceProblem = "line ${lineNumber}: [package] inherits its version from [workspace.package], which this gate cannot compare against VERSION"
            }
            continue
        }

        if ($null -ne $value) {
            return New-VersionRead -Problem "[package].version is declared twice (lines $valueLine and $lineNumber); TOML allows one"
        }

        $parsed = ConvertFrom-TomlVersionValue -Raw $rawValue
        if ($null -ne $parsed.Problem) {
            return New-VersionRead -Problem "line ${lineNumber}: $($parsed.Problem)"
        }

        $value = $parsed.Value
        $valueLine = $lineNumber
    }

    if ($null -ne $value) {
        return New-VersionRead -Value $value
    }
    if ($null -ne $inheritanceProblem) {
        return New-VersionRead -Problem $inheritanceProblem
    }

    New-VersionRead -Problem 'no version key in the [package] table'
}

# Compares VERSION against every manifest and returns records plus failures.
function Invoke-VersionCheck {
    param([Parameter(Mandatory)][string]$RootPath)

    $records = [System.Collections.Generic.List[object]]::new()
    $versionPath = Join-Path $RootPath 'VERSION'
    $expected = $null

    if (-not (Test-Path -LiteralPath $versionPath -PathType Leaf)) {
        $records.Add([pscustomobject]@{
                File    = 'VERSION'
                Field   = ''
                Legacy  = $false
                State   = 'error'
                Actual  = $null
                Problem = 'the VERSION file is missing'
                Fix     = 'create VERSION with a MAJOR.MINOR.PATCH version'
            })
    }
    else {
        $expected = [System.IO.File]::ReadAllText($versionPath).Trim()
        $problem = $null
        if ($expected.Length -eq 0) {
            $problem = 'the VERSION file is empty'
        }
        elseif ($expected -notmatch $script:SemVerPattern) {
            $problem = "'$expected' is not SemVer (MAJOR.MINOR.PATCH)"
        }

        if ($null -ne $problem) {
            $records.Add([pscustomobject]@{
                    File    = 'VERSION'
                    Field   = ''
                    Legacy  = $false
                    State   = 'error'
                    Actual  = $expected
                    Problem = $problem
                    Fix     = 'write a MAJOR.MINOR.PATCH version to VERSION'
                })
            $expected = $null
        }
        else {
            $records.Add([pscustomobject]@{
                    File    = 'VERSION'
                    Field   = ''
                    Legacy  = $false
                    State   = 'match'
                    Actual  = $expected
                    Problem = ''
                    Fix     = ''
                })
        }
    }

    if ($null -eq $expected) {
        return [pscustomobject]@{
            Expected = $null
            Records  = $records.ToArray()
            Failures = $records.ToArray()
        }
    }

    $manifests = @(
        [pscustomobject]@{
            File     = 'frontend/package.json'
            Kind     = 'json'
            Field    = 'version'
            Path     = [string[]]@('version')
            Required = $true
            Legacy   = $false
            Target   = '"version"'
        }
        [pscustomobject]@{
            File     = 'src-tauri/tauri.conf.json'
            Kind     = 'json'
            Field    = 'version'
            Path     = [string[]]@('version')
            Required = $true
            Legacy   = $false
            Target   = '"version"'
        }
        [pscustomobject]@{
            File     = 'src-tauri/Cargo.toml'
            Kind     = 'toml'
            Field    = '[package].version'
            Path     = [string[]]@()
            Required = $true
            Legacy   = $false
            Target   = '[package].version'
        }
        [pscustomobject]@{
            File     = 'wails.json'
            Kind     = 'json'
            Field    = 'info.productVersion'
            Path     = [string[]]@('info', 'productVersion')
            Required = $false
            Legacy   = $true
            Target   = '"info.productVersion"'
        }
    )

    foreach ($manifest in $manifests) {
        $path = Join-Path $RootPath $manifest.File

        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            if ($manifest.Required) {
                $records.Add([pscustomobject]@{
                        File    = $manifest.File
                        Field   = $manifest.Field
                        Legacy  = $manifest.Legacy
                        State   = 'error'
                        Actual  = $null
                        Problem = 'the file is missing'
                        Fix     = "restore $($manifest.File) with $($manifest.Target) set to `"$expected`""
                    })
            }
            else {
                $records.Add([pscustomobject]@{
                        File    = $manifest.File
                        Field   = $manifest.Field
                        Legacy  = $manifest.Legacy
                        State   = 'absent'
                        Actual  = $null
                        Problem = ''
                        Fix     = ''
                    })
            }
            continue
        }

        $text = [System.IO.File]::ReadAllText($path)
        $read = $null
        switch ($manifest.Kind) {
            'json' { $read = Get-JsonManifestValue -Text $text -Field $manifest.Path }
            'toml' { $read = Get-CargoPackageVersion -Text $text }
        }

        if ($null -eq $read -or $null -ne $read.Problem) {
            $records.Add([pscustomobject]@{
                    File    = $manifest.File
                    Field   = $manifest.Field
                    Legacy  = $manifest.Legacy
                    State   = 'error'
                    Actual  = $null
                    Problem = if ($null -eq $read) { 'unreadable manifest' } else { $read.Problem }
                    Fix     = "set $($manifest.Target) to `"$expected`""
                })
            continue
        }

        if ($read.Value -ceq $expected) {
            $records.Add([pscustomobject]@{
                    File    = $manifest.File
                    Field   = $manifest.Field
                    Legacy  = $manifest.Legacy
                    State   = 'match'
                    Actual  = $read.Value
                    Problem = ''
                    Fix     = ''
                })
        }
        else {
            $records.Add([pscustomobject]@{
                    File    = $manifest.File
                    Field   = $manifest.Field
                    Legacy  = $manifest.Legacy
                    State   = 'mismatch'
                    Actual  = $read.Value
                    Problem = ''
                    Fix     = "set $($manifest.Target) to `"$expected`""
                })
        }
    }

    [pscustomobject]@{
        Expected = $expected
        Records  = $records.ToArray()
        Failures = @($records | Where-Object { $_.State -eq 'mismatch' -or $_.State -eq 'error' })
    }
}

# Prints the aligned report; diagnostics follow on failure.
function Write-VersionReport {
    param([Parameter(Mandatory)][pscustomobject]$Result)

    $expectedText = if ($null -ne $Result.Expected) { $Result.Expected } else { '<invalid>' }

    Write-Host ''
    Write-Host '==> Version single source of truth'
    Write-Host "    expected: $expectedText (from VERSION)"
    Write-Host ''

    $fileWidth = 20
    foreach ($record in $Result.Records) {
        if ($record.File.Length -gt $fileWidth) {
            $fileWidth = $record.File.Length
        }
    }

    foreach ($record in $Result.Records) {
        if ($record.State -eq 'match') {
            $label = 'OK  '
            $colour = 'Green'
        }
        elseif ($record.State -eq 'absent') {
            $label = 'SKIP'
            $colour = 'DarkGray'
        }
        else {
            $label = 'FAIL'
            $colour = 'Red'
        }

        $actual = if ($record.State -eq 'absent' -or $null -eq $record.Actual) { '-' } else { $record.Actual }
        $line = "    $label  $($record.File.PadRight($fileWidth))  $actual"

        if ($record.State -eq 'absent') {
            $line += '  (not present; retired Wails manifest, skipped)'
        }
        elseif ($record.Field.Length -gt 0) {
            $suffix = if ($record.Legacy) { "$($record.Field), legacy" } else { $record.Field }
            $line += "  [$suffix]"
        }

        Write-Host $line -ForegroundColor $colour
    }

    Write-Host ''

    $checked = @($Result.Records | Where-Object { $_.State -ne 'absent' })
    $absent = $Result.Records.Count - $checked.Count

    if ($Result.Failures.Count -eq 0) {
        $summary = "    All $($checked.Count) manifests agree on $expectedText"
        if ($absent -gt 0) {
            $summary += " ($absent retired manifest(s) skipped)"
        }
        Write-Host $summary -ForegroundColor Green
        return
    }

    Write-Host "    Version gate failed: $($Result.Failures.Count) of $($checked.Count) manifests did not match VERSION" -ForegroundColor Red

    foreach ($failure in $Result.Failures) {
        Write-Host ''
        Write-Host "    $($failure.File)"
        if ($failure.State -eq 'mismatch') {
            Write-Host "        found:    $($failure.Actual)"
        }
        if ($failure.File -ne 'VERSION') {
            Write-Host "        expected: $expectedText"
        }
        if ($failure.Problem.Length -gt 0) {
            Write-Host "        problem:  $($failure.Problem)"
        }
        if ($failure.Fix.Length -gt 0) {
            Write-Host "        fix:      $($failure.Fix)"
        }
    }
}

# Default fixture: the real manifest shapes, dependency decoys included.
function New-VersionFixture {
    param([string]$Version = '1.0.9')

    @{
        'VERSION'                   = "$Version`n"
        'frontend/package.json'     = @"
{
  "name": "frida-gui-helper-frontend",
  "private": true,
  "version": "$Version",
  "type": "module"
}
"@
        'src-tauri/tauri.conf.json' = @"
{
  "productName": "Frida GUI Helper",
  "version": "$Version",
  "identifier": "com.fridaguihelper.app"
}
"@
        'src-tauri/Cargo.toml'      = @"
[package]
name = "frida-gui-helper"
version = "$Version"
edition = "2021"

[build-dependencies]
tauri-build = { version = "2", features = [] }

[dependencies]
tauri = { version = "2", features = [] }
serde_json = "1"

[dependencies.serde]
version = "1"
features = ["derive"]
"@
        'wails.json'                = @"
{
  "name": "Frida-GUI-Helper",
  "info": {
    "productName": "Frida GUI Helper",
    "productVersion": "$Version"
  }
}
"@
    }
}

function New-SelfTestCase {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][ValidateSet('pass', 'fail')][string]$Expect,
        [Parameter(Mandatory)][hashtable]$Files,
        [scriptblock]$Prepare,
        [string]$ExpectFailureIn,
        [string]$ExpectCargoVersion
    )

    [pscustomobject]@{
        Name               = $Name
        Expect             = $Expect
        Files              = $Files
        Prepare            = $Prepare
        ExpectFailureIn    = $ExpectFailureIn
        ExpectCargoVersion = $ExpectCargoVersion
    }
}

# Proves the checker on temporary fixtures, so the gate cannot rot silently.
function Invoke-VersionSelfTest {
    $expectedVersion = '1.0.9'

    $cases = @(
        (New-SelfTestCase -Name 'accepts the four 2.0 manifests in agreement' -Expect pass -Files (New-VersionFixture))

        (New-SelfTestCase -Name 'treats wails.json as optional once retired' -Expect pass `
                -Files (New-VersionFixture) -Prepare { param($files) $files.Remove('wails.json') })

        (New-SelfTestCase -Name 'ignores dependency version lines and reads the [package] table' -Expect pass `
                -Files (New-VersionFixture) -ExpectCargoVersion $expectedVersion `
                -Prepare {
                    param($files)
                    $files['src-tauri/Cargo.toml'] = @"
[package] # the crate table, comment and all
name = "frida-gui-helper"
version = '1.0.9' # keep in sync with VERSION

[dependencies]
serde_json = { version = "1.0.9" }

[dependencies.serde]
version = "1.0.9"
"@
                })

        (New-SelfTestCase -Name 'ignores a [profile.release] table appended after [package]' -Expect pass `
                -Files (New-VersionFixture) -ExpectCargoVersion $expectedVersion `
                -Prepare {
                    param($files)
                    $files['src-tauri/Cargo.toml'] = @"
[package]
name = "frida-gui-helper"
version = "1.0.9"
edition = "2021"

[dev-dependencies]
tauri = { version = "2", features = ["test"] }

[profile.release]
codegen-units = 1
lto = true
opt-level = "s"
panic = "abort"
strip = true
"@
                })

        (New-SelfTestCase -Name 'fails when only dependency versions match VERSION' -Expect fail `
                -Files (New-VersionFixture) -ExpectFailureIn 'src-tauri/Cargo.toml' `
                -Prepare {
                    param($files)
                    $files['src-tauri/Cargo.toml'] = @"
[package]
name = "frida-gui-helper"
version = "1.0.8"
edition = "2021"

[dependencies.serde]
version = "1.0.9"
"@
                })

        (New-SelfTestCase -Name 'fails when frontend/package.json disagrees' -Expect fail `
                -Files (New-VersionFixture) -ExpectFailureIn 'frontend/package.json' `
                -Prepare {
                    param($files)
                    $files['frontend/package.json'] = '{ "name": "x", "version": "1.0.8" }'
                })

        (New-SelfTestCase -Name 'fails when a present wails.json disagrees' -Expect fail `
                -Files (New-VersionFixture) -ExpectFailureIn 'wails.json' `
                -Prepare {
                    param($files)
                    $files['wails.json'] = '{ "info": { "productVersion": "1.0.8" } }'
                })

        (New-SelfTestCase -Name 'fails when Cargo.toml has no [package] version' -Expect fail `
                -Files (New-VersionFixture) -ExpectFailureIn 'src-tauri/Cargo.toml' `
                -Prepare {
                    param($files)
                    $files['src-tauri/Cargo.toml'] = @"
[package]
name = "frida-gui-helper"
edition = "2021"

[dependencies.serde]
version = "1.0.9"
"@
                })

        (New-SelfTestCase -Name 'fails on a non-string JSON version' -Expect fail `
                -Files (New-VersionFixture) -ExpectFailureIn 'frontend/package.json' `
                -Prepare { param($files) $files['frontend/package.json'] = '{ "version": 109 }' })

        (New-SelfTestCase -Name 'rejects a VERSION that is not MAJOR.MINOR.PATCH' -Expect fail `
                -Files (New-VersionFixture) -ExpectFailureIn 'VERSION' `
                -Prepare { param($files) $files['VERSION'] = "1.0`n" })
    )

    $passed = 0
    $problems = [System.Collections.Generic.List[string]]::new()

    Write-Host ''
    Write-Host '==> Version gate self-test'

    foreach ($case in $cases) {
        $directory = Join-Path ([System.IO.Path]::GetTempPath()) ('frida-gui-version-' + [guid]::NewGuid().ToString('N'))
        $problem = ''

        try {
            New-Item -ItemType Directory -Path $directory -Force | Out-Null

            $files = $case.Files
            if ($null -ne $case.Prepare) {
                $null = & $case.Prepare $files
            }
            foreach ($relative in $files.Keys) {
                $path = Join-Path $directory $relative
                $parent = Split-Path -Parent $path
                New-Item -ItemType Directory -Path $parent -Force | Out-Null
                [System.IO.File]::WriteAllText($path, [string]$files[$relative])
            }

            $result = Invoke-VersionCheck -RootPath $directory
            $ok = ($result.Failures.Count -eq 0) -eq ($case.Expect -eq 'pass')

            if (-not $ok) {
                $problem = "expected the gate to $($case.Expect), got $($result.Failures.Count) failure(s)"
            }
            elseif ($case.ExpectFailureIn.Length -gt 0 -and -not ($result.Failures.File -contains $case.ExpectFailureIn)) {
                $ok = $false
                $problem = "the failure did not name $($case.ExpectFailureIn)"
            }
            elseif ($case.ExpectCargoVersion.Length -gt 0) {
                $cargo = $result.Records | Where-Object { $_.File -eq 'src-tauri/Cargo.toml' }
                if ($cargo.Actual -ne $case.ExpectCargoVersion) {
                    $ok = $false
                    $problem = "Cargo.toml parsed as '$($cargo.Actual)'"
                }
            }
        }
        catch {
            $ok = $false
            $problem = $_.Exception.Message
        }
        finally {
            if (Test-Path -LiteralPath $directory) {
                Remove-Item -LiteralPath $directory -Recurse -Force
            }
        }

        if ($ok) {
            $passed++
            Write-Host "    ok    $($case.Name)" -ForegroundColor Green
        }
        else {
            $problems.Add("$($case.Name): $problem")
            Write-Host "    FAIL  $($case.Name): $problem" -ForegroundColor Red
        }
    }

    Write-Host ''
    if ($problems.Count -eq 0) {
        Write-Host "    Self-test passed: $passed/$($cases.Count) cases" -ForegroundColor Green
        return $true
    }

    Write-Host "    Self-test failed: $($problems.Count) of $($cases.Count) cases" -ForegroundColor Red
    return $false
}

if ($SelfTest) {
    if (-not (Invoke-VersionSelfTest)) {
        exit 1
    }
    exit 0
}

if ([string]::IsNullOrWhiteSpace($Root)) {
    $Root = Split-Path -Parent $PSScriptRoot
}
$Root = (Resolve-Path -LiteralPath $Root).Path

try {
    $check = Invoke-VersionCheck -RootPath $Root
}
catch {
    Write-Host "check-version: unexpected failure: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

Write-VersionReport -Result $check

if ($check.Failures.Count -gt 0) {
    exit 1
}
exit 0
