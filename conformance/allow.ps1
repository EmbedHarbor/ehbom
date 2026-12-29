#requires -Version 7.0
# Run from a checkout or extracted ZIP. Only approve the exact synthetic fixture.
param(
    [string]$Cli = (Join-Path $PSScriptRoot '../ehbom.exe'),
    [string]$ExpectedVersion
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false  # BLOCK and a refused undo are expected.
$exe = (Get-Item -LiteralPath $Cli).FullName
$src = 'testdata/author.json'

function Invoke-Cli([int]$Expected, [string[]]$Command, [string[]]$Answers = @()) {
    # Always supply a finite input stream so even a changed prompt gets EOF.
    $lines = $Answers | & $exe @Command 2> stderr.log
    $code = $LASTEXITCODE
    $err = Get-Content -LiteralPath stderr.log -Raw
    if ($code -ne $Expected -or $err) {
        throw "$($Command[0]) exited $code (expected $Expected). $err"
    }
    return $lines -join "`n"
}

function Assert-Source {
    if ((Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash -ne
        '96c82d4c201623d90e31e0c64ae4521bb39deb1ebf4cd40efa23800ba67edc1e') {
        throw 'Unexpected author fixture. Refusing to supply answers.'
    }
}

function Assert-Same($Left, $Right) {
    if ((Get-FileHash -LiteralPath $Left).Hash -ne (Get-FileHash -LiteralPath $Right).Hash) {
        throw "File contents differ for $Left and $Right"
    }
}

function Assert-Contains([string]$Text, [string[]]$Values) {
    foreach ($value in $Values) {
        if (!$Text.Contains($value)) { throw "Missing expected text '$value'" }
    }
}

function Assert-Match($Left, $Right) {
    Assert-Contains (Invoke-Cli 0 @('compare', $Left, $Right)) 'MATCH'
}

function Assert-History($State) {
    $runs = (Invoke-Cli 0 @('history', '--json') | ConvertFrom-Json).runs
    if ($runs.Count -ne 1 -or $runs[0].state -cne $State -or $runs[0].batchSize -ne 9) {
        throw "Expected one $State batch of nine repairs"
    }
}

$saved = $env:APPDATA, $env:HOME, $env:XDG_CONFIG_HOME
$work = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) "ehbom-$([guid]::NewGuid())")
Push-Location -LiteralPath $work.FullName
try {
    $env:APPDATA = (New-Item -ItemType Directory -Path 'config').FullName
    $env:XDG_CONFIG_HOME = $env:APPDATA
    $env:HOME = (New-Item -ItemType Directory -Path 'home').FullName
    $null = New-Item -ItemType Directory -Path 'testdata'
    foreach ($file in $src, 'testdata/spdx-valid.json', 'testdata/spdx-invalid.json') {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot "../$file") -Destination $file
    }
    Assert-Source
    $version = Invoke-Cli 0 @('version')
    if ($version -cnotmatch '^ehbom \d+\.\d+\.\d+(-[\w.-]+)?$' -or
        ($ExpectedVersion -and $version -cne "ehbom $ExpectedVersion")) { throw "Unexpected version '$version'" }
    # Run the documented SPDX examples from the checkout or extracted ZIP.
    Assert-Contains (Invoke-Cli 0 @('validate', 'testdata/spdx-valid.json')) 'ALLOW'
    Assert-Contains (Invoke-Cli 1 @('validate', 'testdata/spdx-invalid.json')) @('BLOCK', '/creationInfo/created')

    Assert-Contains (Invoke-Cli 0 @('inspect', $src)) @('Revision 1', 'sample@1.0.0')
    $log = Invoke-Cli 1 @('validate', $src, '--profile', 'all', '--details', 'before.json')
    if ((Get-Content before.json -Raw | ConvertFrom-Json).gate -cne 'BLOCK') { throw 'Expected initial BLOCK' }
    Assert-Contains $log @('REVIEW_REQUIRED  CRA-003', 'REVIEW_REQUIRED  CRA-005')

    # Confirm the direct dependency list, then approve the whole preview once.
    $answers = @(
        '1,3-8,10,13', 'HP', '2.4.0', '2026-01-01T00:00:00Z', 'build', 'Sample Labs',
        'MIT', 'sbom@example.invalid', 'component@example.invalid', 'application',
        'demo-app', '1.0.0', 'app', 'pkg:generic/demo-app@1.0.0', 'Sample Labs',
        'product@example.invalid', 'MIT', 'MIT', 'sample', 'complete', 'y', 'y'
    )
    Assert-Source
    $log = Invoke-Cli 0 @('fix', $src, '--interactive', '--profile', 'all') $answers
    if ([regex]::Matches($log, 'Change preview').Count -ne 1 -or
        [regex]::Matches($log, 'Apply these changes').Count -ne 1) { throw 'Expected a single preview and confirmation' }
    $preview = [regex]::Match($log, '(?s)Change preview.*?Apply these changes').Value
    Assert-Contains $preview @('/metadata/component', 'pkg:generic/demo-app@1.0.0',
        'product@example.invalid', '/dependencies', 'sample', '/compositions', 'complete')
    foreach ($rule in 'CRA-003', 'CRA-005') {
        if ($log -cnotmatch "$rule .*REVIEW_REQUIRED -> PASSED") { throw "Missing transition for $rule" }
    }
    Assert-Contains $log 'Overall decision  ALLOW'
    Assert-Source
    $fixed = 'author.fixed.json'
    if ((Invoke-Cli 0 @('inspect', $fixed)) -cnotmatch '(?m)Revision 2\s*$') { throw 'Expected revision 2' }
    Assert-History 'ACTIVE'
    $bundles = @(Get-ChildItem -Directory -Recurse -Filter 'bundle' -Force)
    if ($bundles.Count -ne 1) { throw 'Expected a single history bundle' }
    $bundle = $bundles[0].FullName
    Assert-Same $fixed "$bundle/revised.json"
    Assert-Match 'before.json' "$bundle/before.json"

    $null = Invoke-Cli 0 @('reassess', $src, '--bundle', $bundle, '--details', 'reassessed.json')
    $null = Invoke-Cli 0 @('validate', $fixed, '--profile', 'all', '--details', 'independent.json')
    $report = Get-Content independent.json -Raw | ConvertFrom-Json
    $structure = $report.assessment.cra.structure
    if ($report.gate -cne 'ALLOW' -or $structure.binding -cne 'EXPLICIT' -or
        $structure.dependencies -cne 'DIRECT_DEPENDENCIES_DECLARED' -or $structure.dependencyCount -ne 1) {
        throw 'Expected ALLOW with an explicit subject and one direct dependency'
    }
    $null = Invoke-Cli 0 @('validate', $fixed, '--lock', "$bundle/after.lock.json", '--details', 'locked.json')
    foreach ($file in 'reassessed.json', 'independent.json', 'locked.json') {
        Assert-Match "$bundle/after.json" $file
    }

    Assert-Contains (Invoke-Cli 0 @('undo', '--last')) 'RESTORED'
    Assert-Source
    $restored = Join-Path $bundles[0].Parent.FullName 'restored'
    Assert-Same $src "$restored/working.json"
    Assert-Same $fixed "$bundle/revised.json"
    $null = Invoke-Cli 1 @('validate', "$restored/working.json", '--profile', 'all', '--details', 'restored.json')
    if ((Get-Content restored.json -Raw | ConvertFrom-Json).gate -cne 'BLOCK') { throw 'Expected restored BLOCK' }
    Assert-Match 'before.json' "$restored/after.json"
    Assert-Match 'before.json' 'restored.json'
    Assert-History 'RESTORED'
    Assert-Contains (Invoke-Cli 5 @('undo', '--last', '--json')) 'NO_ACTIVE_FIX'
} finally {
    $env:APPDATA, $env:HOME, $env:XDG_CONFIG_HOME = $saved
    Pop-Location
    Remove-Item -LiteralPath $work.FullName -Recurse -Force
}
Write-Output "PASS  $version  author BLOCK -> ALLOW -> BLOCK, CRA-003 and CRA-005 passed, reports matched and bytes restored"
exit 0
