param(
    [Parameter(Mandatory=$true)][string]$Version,
    [switch]$SkipTests,
    [switch]$SkipRace,
    [switch]$SkipAPK,
    [switch]$SkipSingBox,
    [switch]$ReuseAPK,
    [switch]$DeployVPS,
    [switch]$UpdateWindows,
    [switch]$PublishGitHub,
    [switch]$ServeLAN,
    [string]$ReleaseRoot = '',
    [string]$WinBinDir = '',
    [string]$VpsHost = '',
    [string]$SshKey = '',
    [string]$LanIp = '',
    [string]$NB4ARoot = '',
    [string]$SingBoxRepo = '',
    [string]$AndroidEnv = '',
    [string]$JavaHome = '',
    [string]$ExpectedApkCertSha256 = ''
)

$ErrorActionPreference = 'Continue'

function Write-Utf8NoBom([string]$Path, [string]$Content) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

# Load local maintainer overrides if present (gitignored; see release.local.psd1.example)
$localCfgPath = Join-Path $PSScriptRoot 'release.local.psd1'
$localCfg = if (Test-Path $localCfgPath) { Import-PowerShellDataFile $localCfgPath } else { @{} }

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ReleaseRoot)) {
    $ReleaseRoot = if ($localCfg['ReleaseRoot']) { $localCfg['ReleaseRoot'] } else { Join-Path $repoRoot 'dist' }
}
if ([string]::IsNullOrWhiteSpace($WinBinDir)) {
    $WinBinDir = if ($localCfg['WinBinDir']) { $localCfg['WinBinDir'] } else { Join-Path $env:LOCALAPPDATA 'HyNext' }
}
if ([string]::IsNullOrWhiteSpace($VpsHost)) { $VpsHost = $localCfg['VpsHost'] }
if ([string]::IsNullOrWhiteSpace($SshKey)) { $SshKey = $localCfg['SshKey'] }
if ([string]::IsNullOrWhiteSpace($LanIp)) {
    $LanIp = if ($localCfg['LanIp']) { $localCfg['LanIp'] } else { '127.0.0.1' }
}
if ([string]::IsNullOrWhiteSpace($NB4ARoot)) { $NB4ARoot = $localCfg['NB4ARoot'] }
if ([string]::IsNullOrWhiteSpace($SingBoxRepo)) { $SingBoxRepo = $localCfg['SingBoxRepo'] }
if ([string]::IsNullOrWhiteSpace($AndroidEnv)) { $AndroidEnv = $localCfg['AndroidEnv'] }
if ([string]::IsNullOrWhiteSpace($JavaHome)) { $JavaHome = $localCfg['JavaHome'] }
if ([string]::IsNullOrWhiteSpace($ExpectedApkCertSha256)) { $ExpectedApkCertSha256 = $localCfg['ExpectedApkCertSha256'] }

$ver = $Version.TrimStart('v')
$tag = "v$ver"
$githubRepo = 'siml1ght/Hy2-Next'

# Configure Android/Gradle/Go/Temp caches
if (-not [string]::IsNullOrWhiteSpace($AndroidEnv)) {
    $env:ANDROID_HOME = Join-Path $AndroidEnv 'sdk'
    $env:ANDROID_SDK_ROOT = Join-Path $AndroidEnv 'sdk'
    $env:ANDROID_NDK_HOME = Join-Path $AndroidEnv 'sdk\ndk\25.0.8775105'
    $env:NDK = Join-Path $AndroidEnv 'sdk\ndk\25.0.8775105'
    $env:GRADLE_USER_HOME = Join-Path $AndroidEnv 'gradle'
    $env:GOPATH = Join-Path $AndroidEnv 'go'
    $env:GOMODCACHE = Join-Path $AndroidEnv 'go\pkg\mod'
    $env:GOCACHE = Join-Path $AndroidEnv 'go\cache'
    $env:TEMP = Join-Path $AndroidEnv 'tmp'
    $env:TMP = Join-Path $AndroidEnv 'tmp'
    $env:PATH = "$(Join-Path $AndroidEnv 'go\bin');$env:PATH"
}
if (-not [string]::IsNullOrWhiteSpace($JavaHome)) {
    $env:JAVA_HOME = $JavaHome
    $env:PATH = "$JavaHome\bin;$env:PATH"
}
$env:GOBIND = 'gobind-matsuri'

$buildTools = if ($env:ANDROID_HOME) { Join-Path $env:ANDROID_HOME 'build-tools\35.0.1' } else { '' }
$apksigner = if ($buildTools) { Join-Path $buildTools 'apksigner.bat' } else { 'apksigner' }
$aapt2 = if ($buildTools) { Join-Path $buildTools 'aapt2.exe' } else { 'aapt2' }

$outDir = Join-Path $ReleaseRoot $tag
$latestDir = Join-Path $ReleaseRoot 'latest'
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
New-Item -ItemType Directory -Path $latestDir -Force | Out-Null

Write-Output "=== Hy2-Next Unified Release Pipeline: $tag ==="

# 1. Sync & Local Tests
if (-not $SkipTests) {
    Write-Output "=== [1/6] Local tests (Hy2-Next) + sync-compat ==="
    $env:GOTOOLCHAIN = 'auto'
    Push-Location $repoRoot
    & go vet ./...
    $e = $LASTEXITCODE
    if ($e -eq 0) {
        & go test -count=1 ./hynext/... ./cmd/...
        $e = $LASTEXITCODE
    }
    Pop-Location
    if ($e -ne 0) { Write-Error "Hy2-Next vet/test failed ($e)"; exit $e }

    if ($localCfg['CompatRepo']) {
        & "$PSScriptRoot\sync-compat.ps1" -SourceRepo $repoRoot -RunTests
        if ($LASTEXITCODE -ne 0) { Write-Error "sync-compat failed ($LASTEXITCODE)"; exit $LASTEXITCODE }
    } else {
        Write-Output "CompatRepo not configured; skipping sync-compat."
    }
} else {
    Write-Output "=== [1/6] Skipping tests (-SkipTests) ==="
}

# 2. VPS Race Gate
if (-not $SkipRace) {
    if ([string]::IsNullOrWhiteSpace($VpsHost)) {
        Write-Error "VpsHost not configured. Set it in scripts/release.local.psd1, pass -VpsHost, or use -SkipRace."
        exit 1
    }
    Write-Output "=== [2/6] VPS race gate ($VpsHost) ==="
    $tarFile = Join-Path $env:TEMP "hynext-src-$tag.tar.gz"
    if (Test-Path $tarFile) { Remove-Item -Force $tarFile }
    Push-Location $repoRoot
    & tar.exe --exclude='.git' --exclude='scripts/release.local.psd1' --exclude='dist' -czf $tarFile .
    $e = $LASTEXITCODE
    Pop-Location
    if ($e -ne 0) { Write-Error "tar failed ($e)"; exit $e }

    $sshOpts = @('-o', 'BatchMode=yes')
    if (-not [string]::IsNullOrWhiteSpace($SshKey)) { $sshOpts += @('-i', $SshKey) }

    & scp @sshOpts $tarFile "${VpsHost}:/tmp/hynext-src.tar.gz"
    if ($LASTEXITCODE -ne 0) { Write-Error "scp source failed ($LASTEXITCODE)"; exit $LASTEXITCODE }

    $raceCmd = "set -e; rm -rf /tmp/hynext-race; mkdir -p /tmp/hynext-race; tar -xzf /tmp/hynext-src.tar.gz -C /tmp/hynext-race; cd /tmp/hynext-race; GOMAXPROCS=2 go test -race -count=1 ./hynext/... ./cmd/hynext-server/...; rm -rf /tmp/hynext-race /tmp/hynext-src.tar.gz"
    & ssh @sshOpts $VpsHost $raceCmd
    if ($LASTEXITCODE -ne 0) { Write-Error "VPS race test failed ($LASTEXITCODE)"; exit $LASTEXITCODE }
    Remove-Item -Force $tarFile -ErrorAction SilentlyContinue
} else {
    Write-Output "=== [2/6] Skipping VPS race gate (-SkipRace) ==="
}

# 3. Build Linux Server & Windows Client
Write-Output "=== [3/6] Cross-compiling server (linux/amd64) & client (windows/amd64) ==="
$serverName = "hynext-server-$tag-linux-amd64"
$clientName = "hynext-client-$tag-windows-amd64.exe"
$serverPath = Join-Path $outDir $serverName
$clientPath = Join-Path $outDir $clientName

Push-Location $repoRoot
$env:GOTOOLCHAIN = 'auto'
$env:CGO_ENABLED = '0'

$env:GOOS = 'linux'; $env:GOARCH = 'amd64'
& go build -trimpath -ldflags='-s -w' -o $serverPath ./cmd/hynext-server
$e1 = $LASTEXITCODE

$env:GOOS = 'windows'; $env:GOARCH = 'amd64'
& go build -trimpath -ldflags='-s -w' -o $clientPath ./cmd/hynext-client
$e2 = $LASTEXITCODE

Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
Pop-Location
if ($e1 -ne 0) { Write-Error "Linux server build failed ($e1)"; exit $e1 }
if ($e2 -ne 0) { Write-Error "Windows client build failed ($e2)"; exit $e2 }

# 3b. Build Desktop sing-box-hynext (windows/amd64)
$singboxName = "sing-box-hynext-$tag-windows-amd64.exe"
$singboxPath = Join-Path $outDir $singboxName
$singboxBuilt = $false

if (-not $SkipSingBox -and -not [string]::IsNullOrWhiteSpace($SingBoxRepo) -and (Test-Path $SingBoxRepo)) {
    Write-Output "=== [3b] Building Desktop sing-box-hynext (windows/amd64) ==="
    Push-Location $SingBoxRepo
    $env:GOTOOLCHAIN = 'go1.23.6'
    $env:CGO_ENABLED = '0'
    $env:GOOS = 'windows'; $env:GOARCH = 'amd64'
    & go build -trimpath `
        -tags='with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_dhcp,with_acme' `
        -ldflags="-s -w -X github.com/sagernet/sing-box/constant.Version=1.12.19-hynext-$ver" `
        -o $singboxPath ./cmd/sing-box
    $es = $LASTEXITCODE
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Pop-Location
    if ($es -ne 0) { Write-Error "sing-box-hynext build failed ($es)"; exit $es }
    & $singboxPath version
    if ($LASTEXITCODE -ne 0) { Write-Error "sing-box-hynext version check failed ($LASTEXITCODE)"; exit $LASTEXITCODE }
    $singboxBuilt = $true
} elseif (-not $SkipSingBox) {
    Write-Output "=== [3b] SingBoxRepo not configured; skipping sing-box-hynext build ==="
} else {
    Write-Output "=== [3b] Skipping sing-box-hynext (-SkipSingBox) ==="
}

# 4. Build (or Reuse) libcore.aar + Signed NekoBox HyNext APK
$apkName = "NekoBox-HyNext-$tag-arm64.apk"
$apkPath = Join-Path $outDir $apkName
$apkBuilt = $false
$apkVersionName = ''
$apkVersionCode = 0

if (-not $SkipAPK) {
    if ([string]::IsNullOrWhiteSpace($NB4ARoot) -or -not (Test-Path $NB4ARoot)) {
        Write-Error "NB4ARoot is not configured or missing. Set it in scripts/release.local.psd1 or use -SkipAPK."
        exit 1
    }
    Write-Output "=== [4/6] Preparing & verifying NekoBox HyNext APK ==="
    if ($ReuseAPK) {
        $srcApk = Join-Path $NB4ARoot "dist\NekoBox-HyNext-1.4.2-$tag-arm64.apk"
        if (-not (Test-Path $srcApk)) {
            Write-Error "ReuseAPK requested but file not found: $srcApk"
            exit 1
        }
        Copy-Item -Force -Path $srcApk -Destination $apkPath
    } else {
        $env:GOTOOLCHAIN = 'go1.23.6'
        Push-Location (Join-Path $NB4ARoot 'libcore')
        & gomobile-matsuri.exe bind -v -androidapi 21 -trimpath -ldflags='-s -w' `
            -tags='with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_conntrack' `
            -target=android/arm64 `
            -o (Join-Path $NB4ARoot 'app\libs\libcore.aar') .
        $eb = $LASTEXITCODE
        Pop-Location
        if ($eb -ne 0) { Write-Error "gomobile bind failed ($eb)"; exit $eb }

        $propsPath = Join-Path $NB4ARoot 'nb4a.properties'
        $propsText = ([System.IO.File]::ReadAllText($propsPath)) -replace "`r`n", "`n"
        $targetVerName = "1.4.2-hynext$ver"
        $shortVer = $ver -replace '^(\d+\.\d+)\.0$', '$1'
        $targetShortName = "1.4.2-hynext$shortVer"

        $curVerName = if ($propsText -match '(?m)^VERSION_NAME=([^\r\n]+)$') { $Matches[1].Trim() } else { '' }
        $curVerCode = if ($propsText -match '(?m)^VERSION_CODE=(\d+)\r?$') { [int]$Matches[1] } else { 47 }

        if ($curVerName -ne $targetVerName -and $curVerName -ne $targetShortName) {
            $newVerCode = $curVerCode + 1
            $propsText = $propsText -replace '(?m)^VERSION_NAME=[^\r\n]+$', "VERSION_NAME=$targetVerName"
            $propsText = $propsText -replace '(?m)^VERSION_CODE=\d+\r?$', "VERSION_CODE=$newVerCode"
            Write-Utf8NoBom $propsPath $propsText
            Write-Output "Updated nb4a.properties -> VERSION_NAME=$targetVerName VERSION_CODE=$newVerCode"
        }

        Push-Location $NB4ARoot
        & .\gradlew.bat app:assembleOssRelease --no-daemon
        $eg = $LASTEXITCODE
        Pop-Location
        if ($eg -ne 0) { Write-Error "Gradle assembleOssRelease failed ($eg)"; exit $eg }

        $builtApk = Get-ChildItem -Path (Join-Path $NB4ARoot 'app\build\outputs\apk\oss\release') -Filter 'NekoBox-*-arm64-v8a.apk' |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if (-not $builtApk) { Write-Error "Built APK not found"; exit 1 }
        $distDir = Join-Path $NB4ARoot 'dist'
        if (-not (Test-Path $distDir)) { New-Item -ItemType Directory -Path $distDir -Force | Out-Null }
        Copy-Item -Force -Path $builtApk.FullName -Destination $apkPath
        Copy-Item -Force -Path $builtApk.FullName -Destination (Join-Path $distDir "NekoBox-HyNext-1.4.2-$tag-arm64.apk")
    }

    $certOut = (& $apksigner verify --print-certs $apkPath 2>&1) -join "`n"
    if ($LASTEXITCODE -ne 0) {
        Write-Error "apksigner verify failed:`n$certOut"
        exit 1
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedApkCertSha256)) {
        if ($certOut -notmatch $ExpectedApkCertSha256) {
            Write-Error "APK certificate SHA-256 mismatch! Expected $ExpectedApkCertSha256`nGot:`n$certOut"
            exit 1
        }
        Write-Output "APK cert SHA-256 verified (matches $ExpectedApkCertSha256)"
    } else {
        Write-Output "APK signature verified."
    }

    $badging = (& $aapt2 dump badging $apkPath 2>&1) -join "`n"
    if ($badging -match "versionCode='(\d+)'") { $apkVersionCode = [int]$Matches[1] }
    if ($badging -match "versionName='([^']+)'") { $apkVersionName = $Matches[1] }
    Write-Output "APK badging: versionName=$apkVersionName versionCode=$apkVersionCode"
    $apkBuilt = $true
} else {
    Write-Output "=== [4/6] Skipping APK (-SkipAPK) ==="
}

# 5. Generate SHA256SUMS.txt, latest.json, index.html & Mirror to latest/
Write-Output "=== [5/6] Generating SHA256SUMS.txt, latest.json, index.html ==="
$filesToHash = @($serverPath, $clientPath)
if ($singboxBuilt) { $filesToHash += $singboxPath }
if ($apkBuilt) { $filesToHash += $apkPath }

$shaLines = New-Object System.Collections.Generic.List[string]
$artifactsObj = [ordered]@{}
foreach ($fp in $filesToHash) {
    $fi = Get-Item $fp
    $hash = (Get-FileHash -Path $fp -Algorithm SHA256).Hash.ToLower()
    $shaLines.Add("$hash  $($fi.Name)")
    $key = if ($fi.Name -like '*.apk') {
        'android_arm64'
    } elseif ($fi.Name -like 'sing-box-hynext-*.exe') {
        'singbox_windows_amd64'
    } elseif ($fi.Name -like '*.exe') {
        'windows_amd64'
    } else {
        'linux_amd64'
    }
    $artifactsObj[$key] = [ordered]@{
        file   = $fi.Name
        size   = $fi.Length
        sha256 = $hash
    }
}
$shaText = ($shaLines -join "`n") + "`n"
Write-Utf8NoBom (Join-Path $outDir 'SHA256SUMS.txt') $shaText

$manifest = [ordered]@{
    version          = $tag
    release_url      = "https://github.com/$githubRepo/releases/tag/$tag"
    built_at         = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    apk_version_name = $apkVersionName
    apk_version_code = $apkVersionCode
    artifacts        = $artifactsObj
}
$manifestJson = ($manifest | ConvertTo-Json -Depth 5) + "`n"
Write-Utf8NoBom (Join-Path $outDir 'latest.json') $manifestJson

Get-ChildItem -Path $latestDir -Force | Remove-Item -Force -Recurse
Copy-Item -Force -Path $serverPath -Destination (Join-Path $latestDir $serverName)
Copy-Item -Force -Path $serverPath -Destination (Join-Path $latestDir 'hynext-server-latest-linux-amd64')
Copy-Item -Force -Path $clientPath -Destination (Join-Path $latestDir $clientName)
Copy-Item -Force -Path $clientPath -Destination (Join-Path $latestDir 'hynext-client-latest-windows-amd64.exe')
if ($singboxBuilt) {
    Copy-Item -Force -Path $singboxPath -Destination (Join-Path $latestDir $singboxName)
    Copy-Item -Force -Path $singboxPath -Destination (Join-Path $latestDir 'sing-box-hynext-latest-windows-amd64.exe')
}
if ($apkBuilt) {
    Copy-Item -Force -Path $apkPath -Destination (Join-Path $latestDir $apkName)
    Copy-Item -Force -Path $apkPath -Destination (Join-Path $latestDir 'NekoBox-HyNext-latest-arm64.apk')
}
Copy-Item -Force -Path (Join-Path $outDir 'SHA256SUMS.txt') -Destination (Join-Path $latestDir 'SHA256SUMS.txt')
Copy-Item -Force -Path (Join-Path $outDir 'latest.json') -Destination (Join-Path $latestDir 'latest.json')

$apkCardHtml = if ($apkBuilt) {
    $a = $artifactsObj['android_arm64']
    $mb = [math]::Round($a.size / 1MB, 2)
    "<a class='btn primary' href='$apkName'>Download Android APK ($mb MB)</a><div class='meta'><code>$($a.file)</code><br>versionName: $apkVersionName (code $apkVersionCode)<br>SHA-256: <span class='hash'>$($a.sha256)</span></div>"
} else {
    "<div class='meta'>Android APK not included in this run.</div>"
}
$sbCardHtml = if ($singboxBuilt) {
    $sb = $artifactsObj['singbox_windows_amd64']
    $sbMb = [math]::Round($sb.size / 1MB, 2)
    "<div class='card'><a class='btn' href='$singboxName'>Download Desktop sing-box-hynext ($sbMb MB)</a><div class='meta'><code>$($sb.file)</code><br>SHA-256: <span class='hash'>$($sb.sha256)</span></div></div>"
} else { "" }
$winInfo = $artifactsObj['windows_amd64']
$winMb = [math]::Round($winInfo.size / 1MB, 2)
$linInfo = $artifactsObj['linux_amd64']
$linMb = [math]::Round($linInfo.size / 1MB, 2)

$indexHtml = @"
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Hy2-Next $tag</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#0f1115; color:#eef1f6; margin:0; padding:24px 16px; }
  .wrap { max-width:520px; margin:0 auto; }
  h1 { font-size:22px; margin:0 0 6px; }
  .sub { color:#9aa4b2; font-size:13px; margin-bottom:20px; }
  .card { background:#181c24; border:1px solid #262c38; border-radius:12px; padding:16px; margin-bottom:12px; }
  .btn { display:block; text-align:center; padding:12px 14px; border-radius:8px; text-decoration:none; font-weight:600; font-size:15px; background:#252c3a; color:#eef1f6; }
  .btn.primary { background:#3b82f6; color:#fff; }
  .meta { font-size:12px; color:#9aa4b2; margin-top:8px; line-height:1.5; word-break:break-all; }
  .hash { font-family: monospace; font-size:11px; color:#cbd5e1; }
  code { color:#dbeafe; }
</style>
</head>
<body>
<div class="wrap">
  <h1>Hy2-Next $tag</h1>
  <div class="sub">Unified release bundle &bull; $($manifest.built_at)</div>
  <div class="card">$apkCardHtml</div>
  <div class="card">
    <a class="btn" href="$clientName">Download Windows Client ($winMb MB)</a>
    <div class="meta"><code>$clientName</code><br>SHA-256: <span class="hash">$($winInfo.sha256)</span></div>
  </div>
  $sbCardHtml
  <div class="card">
    <a class="btn" href="$serverName">Download Linux Server ($linMb MB)</a>
    <div class="meta"><code>$serverName</code><br>SHA-256: <span class="hash">$($linInfo.sha256)</span></div>
  </div>
  <div class="card">
    <a class="btn" href="SHA256SUMS.txt">SHA256SUMS.txt</a>
  </div>
</div>
</body>
</html>
"@
Write-Utf8NoBom (Join-Path $latestDir 'index.html') $indexHtml
Write-Utf8NoBom (Join-Path $outDir 'index.html') $indexHtml

# 6. Optional targets
if ($UpdateWindows) {
    Write-Output "=== [6a] Updating Windows client dir ($WinBinDir) ==="
    if (-not (Test-Path $WinBinDir)) { New-Item -ItemType Directory -Path $WinBinDir -Force | Out-Null }
    Copy-Item -Force -Path $clientPath -Destination (Join-Path $WinBinDir "hynext-client-$tag.exe")
    $curExe = Join-Path $WinBinDir 'hynext-client-current.exe'
    $pendingExe = Join-Path $WinBinDir 'hynext-client-pending.exe'
    try {
        Copy-Item -Force -Path $clientPath -Destination $curExe -ErrorAction Stop
        if (Test-Path $pendingExe) { Remove-Item -Force $pendingExe -ErrorAction SilentlyContinue }
        Write-Output "Updated $curExe -> $tag"
    } catch {
        Copy-Item -Force -Path $clientPath -Destination $pendingExe
        Write-Output "hynext-client-current.exe is locked; staged $pendingExe (auto-swaps on next launch)"
    }
    Write-Utf8NoBom (Join-Path $WinBinDir 'VERSION.txt') "$tag`n"
    if ($singboxBuilt) {
        Copy-Item -Force -Path $singboxPath -Destination (Join-Path $WinBinDir "sing-box-hynext-$tag.exe")
        $curSB = Join-Path $WinBinDir 'sing-box-hynext-current.exe'
        $pendingSB = Join-Path $WinBinDir 'sing-box-hynext-pending.exe'
        try {
            Copy-Item -Force -Path $singboxPath -Destination $curSB -ErrorAction Stop
            if (Test-Path $pendingSB) { Remove-Item -Force $pendingSB -ErrorAction SilentlyContinue }
            Write-Output "Updated $curSB -> $tag"
        } catch {
            Copy-Item -Force -Path $singboxPath -Destination $pendingSB
            Write-Output "sing-box-hynext-current.exe is locked; staged $pendingSB"
        }
    }
}

if ($DeployVPS) {
    if ([string]::IsNullOrWhiteSpace($VpsHost)) {
        Write-Error "VpsHost not configured. Set it in scripts/release.local.psd1 or pass -VpsHost."
        exit 1
    }
    Write-Output "=== [6b] Deploying to VPS ($VpsHost) ==="
    $sshOpts = @('-o', 'BatchMode=yes')
    if (-not [string]::IsNullOrWhiteSpace($SshKey)) { $sshOpts += @('-i', $SshKey) }

    & scp @sshOpts $serverPath "${VpsHost}:/opt/hynext/${serverName}.tmp"
    if ($LASTEXITCODE -ne 0) { Write-Error "scp server binary failed ($LASTEXITCODE)"; exit $LASTEXITCODE }

    $deployScript = @"
set -e
UNIT=/etc/systemd/system/hynext-server.service
BIN=/opt/hynext/$serverName
CUR=/opt/hynext/hynext-server-current
mv -f `${BIN}.tmp `$BIN
chmod 755 `$BIN

PREV_BIN=""
if [ -L `$CUR ]; then
  PREV_BIN=`$(readlink -f `$CUR)
else
  PREV_BIN=`$(awk '/^ExecStart=/ {sub(/^ExecStart=/, "", `$0); print `$1; exit}' `$UNIT)
fi

cp -a `$UNIT `${UNIT}.bak-pre-$tag
ln -sfn `$BIN `$CUR
sed -i "s|^Description=.*|Description=hynext-server $tag|" `$UNIT
sed -i -E "s|^ExecStart=[^ ]+|ExecStart=`$CUR|" `$UNIT
systemctl daemon-reload
systemctl restart hynext-server
sleep 2
if ! systemctl is-active --quiet hynext-server; then
  echo "DEPLOY FAILED — rolling back to `$PREV_BIN"
  if [ -n "`$PREV_BIN" ] && [ -f "`$PREV_BIN" ]; then
    ln -sfn `$PREV_BIN `$CUR
  fi
  cp -a `${UNIT}.bak-pre-$tag `$UNIT
  systemctl daemon-reload
  systemctl restart hynext-server || true
  journalctl -u hynext-server -n 30 --no-pager || true
  exit 1
fi
systemctl status hynext-server --no-pager -l | head -n 12
"@
    $deployScriptUnix = $deployScript -replace "`r`n", "`n"
    $deployScriptUnix | & ssh @sshOpts $VpsHost "tr -d '\r' | bash -s"
    if ($LASTEXITCODE -ne 0) { Write-Error "VPS deploy failed ($LASTEXITCODE)"; exit $LASTEXITCODE }
}

if ($PublishGitHub) {
    Write-Output "=== [6c] Publishing GitHub Release $tag ($githubRepo) ==="
    & gh auth status | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Error "gh auth status failed ($LASTEXITCODE)"; exit $LASTEXITCODE }

    Push-Location $repoRoot
    & git rev-parse -q --verify "refs/tags/$tag" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        & git tag -a $tag -m "Release $tag"
        if ($LASTEXITCODE -ne 0) { Pop-Location; Write-Error "git tag $tag failed ($LASTEXITCODE)"; exit $LASTEXITCODE }
    }
    & git push origin main
    if ($LASTEXITCODE -ne 0) { Pop-Location; Write-Error "git push origin main failed ($LASTEXITCODE)"; exit $LASTEXITCODE }
    & git push origin $tag
    if ($LASTEXITCODE -ne 0) { Pop-Location; Write-Error "git push origin $tag failed ($LASTEXITCODE)"; exit $LASTEXITCODE }
    Pop-Location

    $notesLines = @(
        "## Hy2-Next $tag",
        "",
        "### Quick Install / Upgrade",
        "- **Linux VPS (server):** ``curl -fsSL https://raw.githubusercontent.com/$githubRepo/main/scripts/install-server.sh | sudo bash``",
        "- **Windows (client):** ``irm https://raw.githubusercontent.com/$githubRepo/main/scripts/install-client.ps1 | iex``",
        "- **Android:** install ``$apkName`` (in-app updates via **About -> Check update** from v0.20.1+).",
        "",
        "### Artifacts",
        "- **Linux server:** ``$serverName``",
        "- **Windows client:** ``$clientName``"
    )
    if ($singboxBuilt) {
        $notesLines += "- **Desktop sing-box core (Windows):** ``$singboxName`` (see ``docs/SING_BOX_DESKTOP.md``)"
    }
    if ($apkBuilt) {
        $notesLines += "- **Android APK (arm64-v8a):** ``$apkName`` (``$apkVersionName``, versionCode ``$apkVersionCode``)"
    }
    $notesLines += @(
        "",
        "### SHA-256",
        '```text',
        $shaText.TrimEnd(),
        '```'
    )
    $notesPath = Join-Path $outDir 'RELEASE_NOTES.md'
    Write-Utf8NoBom $notesPath (($notesLines -join "`n") + "`n")

    $ghAssets = @($serverPath, $clientPath, (Join-Path $outDir 'SHA256SUMS.txt'), (Join-Path $outDir 'latest.json'))
    if ($singboxBuilt) { $ghAssets += $singboxPath }
    if ($apkBuilt) { $ghAssets += $apkPath }
    & gh release view $tag --repo $githubRepo | Out-Null
    if ($LASTEXITCODE -eq 0) {
        & gh release upload $tag @ghAssets --repo $githubRepo --clobber
        if ($LASTEXITCODE -ne 0) { Write-Error "GitHub release upload failed ($LASTEXITCODE)"; exit $LASTEXITCODE }
        & gh release edit $tag --repo $githubRepo --notes-file $notesPath
    } else {
        & gh release create $tag @ghAssets --repo $githubRepo --title "Hy2-Next $tag" --notes-file $notesPath
    }
    if ($LASTEXITCODE -ne 0) { Write-Error "GitHub release publish failed ($LASTEXITCODE)"; exit $LASTEXITCODE }
}

Write-Output "=== Release bundle ready: $outDir ==="
Write-Output "=== Latest mirror ready:  $latestDir ==="

if ($ServeLAN) {
    Write-Output "Serving $latestDir at http://${LanIp}:8765/"
    & python -m http.server 8765 --bind 0.0.0.0 --directory $latestDir
}
exit 0
