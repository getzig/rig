# Installer for rig and rig-proxy on Windows.
# Usage:
#   irm https://raw.githubusercontent.com/getzig/rig/main/install.ps1 | iex
#
# Environment variables:
#   RIG_VERSION            Version to install (default: latest; e.g. 0.1.0 or v0.1.0)
#   RIG_INSTALL_DIR        Destination directory (default: %LOCALAPPDATA%\rig\bin)
#   RIG_REPO               GitHub repository (default: getzig/rig)
#   RIG_DOWNLOAD_BASE_URL  Override download base URL (requires explicit RIG_VERSION)
#   RIG_NO_MODIFY_PATH     Set to 1 to skip updating the user PATH environment variable

$ErrorActionPreference = 'Stop'

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    } catch {}
}

$Repo = if ($env:RIG_REPO) { $env:RIG_REPO } else { 'getzig/rig' }
$InstallDir = if ($env:RIG_INSTALL_DIR) { $env:RIG_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'rig\bin' }
$RequestedVersion = if ($env:RIG_VERSION) { $env:RIG_VERSION } else { 'latest' }
$DownloadBaseUrl = if ($env:RIG_DOWNLOAD_BASE_URL) { $env:RIG_DOWNLOAD_BASE_URL.TrimEnd('/') } else { '' }
$NoModifyPath = ($env:RIG_NO_MODIFY_PATH -eq '1')

function Get-RigTarget {
    $arch = $null
    try {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {
        $arch = $env:PROCESSOR_ARCHITECTURE
    }

    switch -Regex ($arch) {
        '^(X64|AMD64)$' { return 'x86_64-windows-gnu' }
        '^(Arm64|ARM64)$' { return 'aarch64-windows-gnu' }
        default { throw "Unsupported Windows architecture: $arch (build from source with 'zig build')" }
    }
}

function Resolve-LatestTag {
    param([string]$Repository)

    $latestUrl = "https://github.com/$Repository/releases/latest"
    try {
        $req = [System.Net.HttpWebRequest]::Create($latestUrl)
        $req.Method = 'HEAD'
        $req.AllowAutoRedirect = $false
        $req.UserAgent = 'rig-installer'
        $resp = $req.GetResponse()
        $location = $resp.Headers['Location']
        $resp.Close()
        if ($location) {
            $tag = ($location.TrimEnd('/') -split '/')[-1]
            if ($tag -like 'v*') { return $tag }
        }
    } catch [System.Net.WebException] {
        if ($_.Exception.Response) {
            $location = $_.Exception.Response.Headers['Location']
            if ($location) {
                $tag = ($location.TrimEnd('/') -split '/')[-1]
                if ($tag -like 'v*') { return $tag }
            }
        }
    } catch {}

    $apiUrl = "https://api.github.com/repos/$Repository/releases/latest"
    $release = Invoke-RestMethod -Uri $apiUrl -Headers @{ 'User-Agent' = 'rig-installer' }
    if ($release.tag_name) {
        return $release.tag_name
    }
    throw "Failed to resolve latest release tag for $Repository (set `$env:RIG_VERSION='vX.Y.Z' explicitly)"
}

$Target = Get-RigTarget

if ($RequestedVersion -eq 'latest') {
    if ($DownloadBaseUrl) {
        throw 'RIG_VERSION must be explicitly set when RIG_DOWNLOAD_BASE_URL is used'
    }
    $Tag = Resolve-LatestTag -Repository $Repo
} elseif ($RequestedVersion.StartsWith('v')) {
    $Tag = $RequestedVersion
} else {
    $Tag = "v$RequestedVersion"
}

$Version = $Tag.TrimStart('v')
$PkgName = "rig-$Version-$Target"
$Archive = "$PkgName.zip"
$BaseUrl = if ($DownloadBaseUrl) { $DownloadBaseUrl } else { "https://github.com/$Repo/releases/download/$Tag" }

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("rig-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    Write-Host "Installing rig $Tag ($Target)..."
    $ArchivePath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir 'SHA256SUMS.txt'

    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

    $ExpectedSha = $null
    foreach ($line in (Get-Content -Path $SumsPath)) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -eq $Archive) {
                $ExpectedSha = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $ExpectedSha) {
        throw "Checksum entry for $Archive not found in SHA256SUMS.txt"
    }

    $ActualSha = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualSha -ne $ExpectedSha) {
        throw "SHA-256 mismatch for ${Archive}: expected $ExpectedSha, got $ActualSha"
    }

    $ExtractDir = Join-Path $TmpDir 'extract'
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

    $SrcDir = Join-Path $ExtractDir $PkgName
    $RigSrc = Join-Path $SrcDir 'rig.exe'
    $ProxySrc = Join-Path $SrcDir 'rig-proxy.exe'
    if (-not (Test-Path $RigSrc) -or -not (Test-Path $ProxySrc)) {
        throw 'Archive is missing rig.exe or rig-proxy.exe'
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -Path $RigSrc -Destination (Join-Path $InstallDir 'rig.exe') -Force
    Copy-Item -Path $ProxySrc -Destination (Join-Path $InstallDir 'rig-proxy.exe') -Force

    Write-Host "Installed rig.exe and rig-proxy.exe to $InstallDir"

    if (-not $NoModifyPath) {
        $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $PathEntries = @()
        if ($UserPath) {
            $PathEntries = $UserPath -split ';' | Where-Object { $_ -ne '' }
        }
        $NormalizedInstallDir = $InstallDir.TrimEnd('\')
        $AlreadyInPath = $false
        foreach ($entry in $PathEntries) {
            if ($entry.TrimEnd('\').Equals($NormalizedInstallDir, [System.StringComparison]::OrdinalIgnoreCase)) {
                $AlreadyInPath = $true
                break
            }
        }
        if (-not $AlreadyInPath) {
            $NewUserPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
            [Environment]::SetEnvironmentVariable('Path', $NewUserPath, 'User')
            $env:Path = "$env:Path;$InstallDir"
            Write-Host "Added $InstallDir to your user PATH (restart your terminal if needed)."
        }
    }

    $InstalledVer = & (Join-Path $InstallDir 'rig.exe') --version
    Write-Host "Verified: $InstalledVer"
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
