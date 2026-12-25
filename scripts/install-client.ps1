param(
    [string]$Version = '',
    [string]$InstallDir = ''
)

$ErrorActionPreference = 'Continue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$repo = 'siml1ght/Hy2-Next'
$headers = @{ 'User-Agent' = 'Hy2-Next-Installer' }

function Write-Utf8NoBom([string]$Path, [string]$Content) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if (-not [string]::IsNullOrWhiteSpace($env:HYNEXT_INSTALL_DIR)) {
        $InstallDir = $env:HYNEXT_INSTALL_DIR
    } else {
        $InstallDir = Join-Path $env:LOCALAPPDATA 'HyNext'
    }
}

$apiUrl = if ([string]::IsNullOrWhiteSpace($Version)) {
    "https://api.github.com/repos/$repo/releases/latest"
} else {
    $tagReq = 'v' + $Version.TrimStart('v')
    "https://api.github.com/repos/$repo/releases/tags/$tagReq"
}

Write-Output "=== Hy2-Next Windows Client Installer ==="
$rel = Invoke-RestMethod -Uri $apiUrl -Headers $headers -ErrorAction Stop
$tag = $rel.tag_name
$clientAsset = $rel.assets | Where-Object { $_.name -like 'hynext-client-*-windows-amd64.exe' } | Select-Object -First 1
$shaAsset = $rel.assets | Where-Object { $_.name -eq 'SHA256SUMS.txt' } | Select-Object -First 1

if (-not $clientAsset -or -not $shaAsset) {
    throw "Required release assets not found in $tag ($($rel.html_url))"
}

$dlDir = Join-Path $env:TEMP "hynext-install-$tag"
if (Test-Path $dlDir) { Remove-Item -Force -Recurse $dlDir }
New-Item -ItemType Directory -Path $dlDir -Force | Out-Null

try {
    $exeTmp = Join-Path $dlDir $clientAsset.name
    $shaTmp = Join-Path $dlDir 'SHA256SUMS.txt'
    Write-Output "Downloading $($clientAsset.name) ($tag)..."
    Invoke-WebRequest -Uri $clientAsset.browser_download_url -Headers $headers -OutFile $exeTmp -UseBasicParsing -ErrorAction Stop
    Invoke-WebRequest -Uri $shaAsset.browser_download_url -Headers $headers -OutFile $shaTmp -UseBasicParsing -ErrorAction Stop

    $expectedHash = ''
    foreach ($line in (Get-Content $shaTmp)) {
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            if ($Matches[2].Trim() -eq $clientAsset.name) {
                $expectedHash = $Matches[1].ToLower()
                break
            }
        }
    }
    if ([string]::IsNullOrWhiteSpace($expectedHash)) {
        throw "Checksum for $($clientAsset.name) not found in SHA256SUMS.txt"
    }
    $actualHash = (Get-FileHash -Path $exeTmp -Algorithm SHA256).Hash.ToLower()
    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 mismatch! Expected $expectedHash, got $actualHash"
    }
    Write-Output "SHA-256 verified: $actualHash"

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -Force -Path $exeTmp -Destination (Join-Path $InstallDir "hynext-client-$tag.exe")
    $curExe = Join-Path $InstallDir 'hynext-client-current.exe'
    $pendingExe = Join-Path $InstallDir 'hynext-client-pending.exe'
    try {
        Copy-Item -Force -Path $exeTmp -Destination $curExe -ErrorAction Stop
        if (Test-Path $pendingExe) { Remove-Item -Force $pendingExe -ErrorAction SilentlyContinue }
    } catch {
        Copy-Item -Force -Path $exeTmp -Destination $pendingExe
        Write-Warning "hynext-client-current.exe is in use; staged $pendingExe"
    }
    Write-Utf8NoBom (Join-Path $InstallDir 'VERSION.txt') "$tag`n"

    # Save updater script alongside the client
    $updaterUrl = "https://raw.githubusercontent.com/$repo/main/scripts/update-client.ps1"
    try {
        Invoke-WebRequest -Uri $updaterUrl -Headers $headers -OutFile (Join-Path $InstallDir 'update-hynext.ps1') -UseBasicParsing -ErrorAction Stop
    } catch {
        Write-Warning "Could not download update-hynext.ps1: $_"
    }

    Write-Output ""
    Write-Output "Installed Hy2-Next $tag to: $InstallDir"
    Write-Output "Run SOCKS5 client:"
    Write-Output "  `"$curExe`" -listen 127.0.0.1:1088 -uri `"hynext://...`""
    Write-Output "Update later:"
    Write-Output "  powershell -ExecutionPolicy Bypass -File `"$(Join-Path $InstallDir 'update-hynext.ps1')`""
} finally {
    if (Test-Path $dlDir) { Remove-Item -Force -Recurse $dlDir -ErrorAction SilentlyContinue }
}
exit 0
