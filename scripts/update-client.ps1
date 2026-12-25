param(
    [string]$Repo = 'siml1ght/Hy2-Next',
    [string]$Version = '',
    [string]$InstallDir = '',
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Continue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$headers = @{ 'User-Agent' = 'Hy2-Next-Updater' }

function Write-Utf8NoBom([string]$Path, [string]$Content) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    if ((Test-Path (Join-Path $scriptDir 'hynext-client-current.exe')) -or (Test-Path (Join-Path $scriptDir 'start-hynext.ps1'))) {
        $InstallDir = $scriptDir
    } else {
        $InstallDir = Join-Path $env:LOCALAPPDATA 'HyNext'
    }
}

$apiUrl = if ([string]::IsNullOrWhiteSpace($Version)) {
    "https://api.github.com/repos/$Repo/releases/latest"
} else {
    $tagReq = 'v' + $Version.TrimStart('v')
    "https://api.github.com/repos/$Repo/releases/tags/$tagReq"
}

try {
    $rel = Invoke-RestMethod -Uri $apiUrl -Headers $headers -ErrorAction Stop
} catch {
    Write-Error "Failed to query GitHub release ($apiUrl): $_"
    exit 1
}

$tagName = $rel.tag_name
$verFile = Join-Path $InstallDir 'VERSION.txt'
$curVer = if (Test-Path $verFile) { (Get-Content $verFile -Raw).Trim() } else { 'unknown' }

Write-Output "Current: $curVer | Latest: $tagName"
Write-Output "Release: $($rel.html_url)"

if ($CheckOnly) {
    exit 0
}

$clientAsset = $rel.assets | Where-Object { $_.name -like 'hynext-client-*-windows-amd64.exe' } | Select-Object -First 1
$shaAsset = $rel.assets | Where-Object { $_.name -eq 'SHA256SUMS.txt' } | Select-Object -First 1
if (-not $clientAsset -or -not $shaAsset) {
    Write-Error "Required release assets not found in $tagName."
    exit 1
}

$dlDir = Join-Path $env:TEMP "hynext-update-$tagName"
if (Test-Path $dlDir) { Remove-Item -Force -Recurse $dlDir }
New-Item -ItemType Directory -Path $dlDir -Force | Out-Null

try {
    $exePath = Join-Path $dlDir $clientAsset.name
    $shaPath = Join-Path $dlDir 'SHA256SUMS.txt'
    Invoke-WebRequest -Uri $clientAsset.browser_download_url -Headers $headers -OutFile $exePath -UseBasicParsing -ErrorAction Stop
    Invoke-WebRequest -Uri $shaAsset.browser_download_url -Headers $headers -OutFile $shaPath -UseBasicParsing -ErrorAction Stop

    $expectedHash = ''
    foreach ($line in (Get-Content $shaPath)) {
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            if ($Matches[2].Trim() -eq $clientAsset.name) {
                $expectedHash = $Matches[1].ToLower()
                break
            }
        }
    }
    if ([string]::IsNullOrWhiteSpace($expectedHash)) {
        Write-Error "Hash for $($clientAsset.name) not found in SHA256SUMS.txt"
        exit 1
    }

    $actualHash = (Get-FileHash -Path $exePath -Algorithm SHA256).Hash.ToLower()
    if ($actualHash -ne $expectedHash) {
        Write-Error "SHA-256 mismatch! Expected $expectedHash, got $actualHash"
        exit 1
    }
    Write-Output "SHA-256 verified: $actualHash"

    if (-not (Test-Path $InstallDir)) { New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null }
    Copy-Item -Force -Path $exePath -Destination (Join-Path $InstallDir "hynext-client-$tagName.exe")
    $curExe = Join-Path $InstallDir 'hynext-client-current.exe'
    $pendingExe = Join-Path $InstallDir 'hynext-client-pending.exe'
    try {
        Copy-Item -Force -Path $exePath -Destination $curExe -ErrorAction Stop
        if (Test-Path $pendingExe) { Remove-Item -Force $pendingExe -ErrorAction SilentlyContinue }
        Write-Output "Updated $curExe -> $tagName"
    } catch {
        Copy-Item -Force -Path $exePath -Destination $pendingExe
        Write-Output "hynext-client-current.exe is locked; staged $pendingExe (auto-swaps on next launch)"
    }
    Write-Utf8NoBom $verFile "$tagName`n"
    Write-Output "Done: $InstallDir now on $tagName"
} finally {
    if (Test-Path $dlDir) { Remove-Item -Force -Recurse $dlDir -ErrorAction SilentlyContinue }
}
exit 0
