param(
    [string]$SourceRepo = '',
    [string]$CompatRepo = '',
    [string]$SingBoxRepo = '',
    [string]$AndroidEnv = '',
    [switch]$RunTests
)

$ErrorActionPreference = 'Continue'

function Write-Utf8NoBom([string]$Path, [string]$Content) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

function Strip-TopLevelFunction([string]$Text, [string]$FuncPrefix) {
    $lines = $Text -split "`r?`n"
    $out = New-Object System.Collections.Generic.List[string]
    $skipping = $false
    $depth = 0
    for ($i = 0; $i -lt $lines.Length; $i++) {
        $line = $lines[$i]
        if (-not $skipping) {
            if ($line.StartsWith($FuncPrefix)) {
                $skipping = $true
                $opens = ([regex]::Matches($line, '\{')).Count
                $closes = ([regex]::Matches($line, '\}')).Count
                $depth = $opens - $closes
                if ($depth -le 0 -and $opens -gt 0) {
                    $skipping = $false
                }
                continue
            }
            $out.Add($line)
        } else {
            $opens = ([regex]::Matches($line, '\{')).Count
            $closes = ([regex]::Matches($line, '\}')).Count
            $depth += ($opens - $closes)
            if ($depth -le 0) {
                $skipping = $false
                if (($i + 1) -lt $lines.Length -and $lines[$i + 1].Trim() -eq '') {
                    $i++
                }
            }
        }
    }
    return ($out -join "`n")
}

# Load local maintainer overrides if present (gitignored)
$localCfgPath = Join-Path $PSScriptRoot 'release.local.psd1'
$localCfg = if (Test-Path $localCfgPath) { Import-PowerShellDataFile $localCfgPath } else { @{} }

if ([string]::IsNullOrWhiteSpace($SourceRepo)) {
    $SourceRepo = if ($localCfg['SourceRepo']) { $localCfg['SourceRepo'] } else { Split-Path -Parent $PSScriptRoot }
}
if ([string]::IsNullOrWhiteSpace($CompatRepo)) {
    $CompatRepo = if ($localCfg['CompatRepo']) { $localCfg['CompatRepo'] } else { $env:HYNEXT_COMPAT_REPO }
}
if ([string]::IsNullOrWhiteSpace($SingBoxRepo)) {
    $SingBoxRepo = if ($localCfg['SingBoxRepo']) { $localCfg['SingBoxRepo'] } else { $env:SING_BOX_REPO }
}
if ([string]::IsNullOrWhiteSpace($AndroidEnv)) {
    $AndroidEnv = if ($localCfg['AndroidEnv']) { $localCfg['AndroidEnv'] } else { $env:ANDROID_ENV }
}

if ([string]::IsNullOrWhiteSpace($CompatRepo)) {
    Write-Error "CompatRepo is not configured. Set it in scripts/release.local.psd1 or pass -CompatRepo."
    exit 1
}

$srcHynext = Join-Path $SourceRepo 'hynext'
$dstHynext = Join-Path $CompatRepo 'hynext'
$preserveFiles = @('reliability_synctest_test.go', 'reliability_synctest_stub_test.go')
$skipCompatFiles = @('v22_wave1_test.go', 'v22_wave11_test.go', 'v22_wave12_test.go', 'wave_a_test.go')

if (-not (Test-Path $srcHynext)) { throw "Source directory not found: $srcHynext" }
if (-not (Test-Path $dstHynext)) { New-Item -ItemType Directory -Path $dstHynext -Force | Out-Null }

Write-Output "=== Syncing hynext/*.go and testdata/* -> $dstHynext ==="

$srcGoFiles = Get-ChildItem -Path $srcHynext -Filter '*.go' -File | Where-Object { $skipCompatFiles -notcontains $_.Name }
$srcGoNames = @($srcGoFiles | Select-Object -ExpandProperty Name)
foreach ($f in $srcGoFiles) {
    Copy-Item -Force -Path $f.FullName -Destination (Join-Path $dstHynext $f.Name)
}

foreach ($f in (Get-ChildItem -Path $dstHynext -Filter '*.go' -File)) {
    if ($srcGoNames -notcontains $f.Name -and $preserveFiles -notcontains $f.Name) {
        Write-Output "Removing stale file: $($f.Name)"
        Remove-Item -Force $f.FullName
    }
}

$srcTestdata = Join-Path $srcHynext 'testdata'
$dstTestdata = Join-Path $dstHynext 'testdata'
if (Test-Path $srcTestdata) {
    if (-not (Test-Path $dstTestdata)) { New-Item -ItemType Directory -Path $dstTestdata -Force | Out-Null }
    Copy-Item -Force -Recurse -Path (Join-Path $srcTestdata '*') -Destination $dstTestdata
}

Write-Output "=== Applying deterministic compat transforms ==="

foreach ($name in @('adaptive_cc.go', 'v09_test.go', 'reliability_test.go', 'v22_wave2_test.go')) {
    $p = Join-Path $dstHynext $name
    if (-not (Test-Path $p)) { continue }
    $content = [System.IO.File]::ReadAllText($p)
    $content = $content -replace "(?m)^[ \t]*`"github\.com/sagernet/quic-go/monotime`"\r?\n", ''
    $content = $content.Replace('monotime.Time', 'time.Time')
    $content = $content.Replace('monotime.Now()', 'time.Now()')
    $content = $content.Replace('.Sub(0)', '.Sub(time.Unix(0, 0))')
    $content = $content.Replace('congestion.InitialPacketSize)', 'congestion.InitialPacketSizeIPv4)')
    Write-Utf8NoBom $p $content
}

foreach ($name in @('crypto_v13.go', 'utls_dial.go', 'v24_test.go')) {
    $p = Join-Path $dstHynext $name
    if (-not (Test-Path $p)) { continue }
    $content = [System.IO.File]::ReadAllText($p)
    $content = $content.Replace('github.com/refraction-networking/utls', 'github.com/metacubex/utls')
    Write-Utf8NoBom $p $content
}

$quicPath = Join-Path $dstHynext 'quic.go'
if (Test-Path $quicPath) {
    $content = [System.IO.File]::ReadAllText($quicPath)
    $content = $content.Replace('*quic.Stream', 'quic.Stream')
    $content = $content.Replace('*quic.Conn', 'quic.Connection')
    Write-Utf8NoBom $quicPath $content
}

$relPath = Join-Path $dstHynext 'reliability_test.go'
if (Test-Path $relPath) {
    $content = [System.IO.File]::ReadAllText($relPath)
    $content = $content -replace "(?m)^[ \t]*`"testing/synctest`"\r?\n", ''
    $content = Strip-TopLevelFunction $content 'func testMuxOneWay(t *testing.T)'
    $content = Strip-TopLevelFunction $content 'func testPartialFrame(t *testing.T)'
    Write-Utf8NoBom $relPath $content
}

if ($RunTests) {
    Write-Output "=== Running compat & sing-box tests ==="
    if (-not [string]::IsNullOrWhiteSpace($AndroidEnv)) {
        $env:GOPATH = Join-Path $AndroidEnv 'go'
        $env:GOMODCACHE = Join-Path $AndroidEnv 'go\pkg\mod'
        $env:GOCACHE = Join-Path $AndroidEnv 'go\cache'
        $env:TEMP = Join-Path $AndroidEnv 'tmp'
        $env:TMP = Join-Path $AndroidEnv 'tmp'
        $env:PATH = "$(Join-Path $AndroidEnv 'go\bin');$env:PATH"
    }
    $env:GOTOOLCHAIN = 'go1.23.6'

    Push-Location $CompatRepo
    & go vet ./hynext/...
    $e1 = $LASTEXITCODE
    if ($e1 -eq 0) {
        & go test -count=1 ./hynext/...
        $e1 = $LASTEXITCODE
    }
    Pop-Location
    if ($e1 -ne 0) {
        Write-Error "Hy2-Next-compat vet/test failed (exit $e1)"
        exit $e1
    }

    if (-not [string]::IsNullOrWhiteSpace($SingBoxRepo) -and (Test-Path $SingBoxRepo)) {
        Push-Location $SingBoxRepo
        & go test -count=1 -tags='with_quic,with_utls' ./protocol/hynext/...
        $e2 = $LASTEXITCODE
        Pop-Location
        if ($e2 -ne 0) {
            Write-Error "sing-box protocol/hynext test failed (exit $e2)"
            exit $e2
        }
    }
}

Write-Output "=== sync-compat COMPLETE ==="
exit 0
