[CmdletBinding()]
param(
    [switch]$SkipInstaller,
    [switch]$NoClean
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$DistDir = Join-Path $RepoRoot "dist"
$InstallerOutputDir = Join-Path $RepoRoot "installer\output"

Set-Location $RepoRoot

function Remove-BuildPath {
    param([string]$RelativePath)

    $target = Join-Path $RepoRoot $RelativePath
    if (-not (Test-Path $target)) {
        return
    }

    $resolved = Resolve-Path $target
    if (-not $resolved.Path.StartsWith($RepoRoot.Path, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to remove path outside repository: $($resolved.Path)"
    }

    Remove-Item -LiteralPath $resolved.Path -Recurse -Force
}

function Find-InnoSetupCompiler {
    $fromPath = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
    if ($fromPath) {
        return $fromPath.Source
    }

    $programFiles = [Environment]::GetEnvironmentVariable("ProgramFiles")
    $programFilesX86 = [Environment]::GetEnvironmentVariable("ProgramFiles(x86)")
    $localAppData = [Environment]::GetEnvironmentVariable("LOCALAPPDATA")
    $candidates = @()
    if ($localAppData) {
        $candidates += Join-Path $localAppData "Programs\Inno Setup 6\ISCC.exe"
    }
    if ($programFiles) {
        $candidates += Join-Path $programFiles "Inno Setup 6\ISCC.exe"
    }
    if ($programFilesX86) {
        $candidates += Join-Path $programFilesX86 "Inno Setup 6\ISCC.exe"
    }

    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path $candidate)) {
            return $candidate
        }
    }

    return $null
}

function Invoke-PyInstallerBuild {
    param([string]$SpecPath)

    python -m PyInstaller --noconfirm --clean $SpecPath
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller failed for $SpecPath with exit code $LASTEXITCODE"
    }
}

if (-not $NoClean) {
    Remove-BuildPath "build"
    Remove-BuildPath "dist"
    Remove-BuildPath "installer\output"
}

Write-Host "Building ZMFF executables with PyInstaller..."
Invoke-PyInstallerBuild "installer\ZMFF-Web.spec"
Invoke-PyInstallerBuild "installer\ZMFF-CLI.spec"

$webExe = Join-Path $DistDir "ZMFF-Web.exe"
$cliExe = Join-Path $DistDir "ZMFF-CLI.exe"
if (-not (Test-Path $webExe)) {
    throw "Expected build output was not created: $webExe"
}
if (-not (Test-Path $cliExe)) {
    throw "Expected build output was not created: $cliExe"
}

if ($SkipInstaller) {
    Write-Host "Installer build skipped. Executables are in: $DistDir"
    exit 0
}

$iscc = Find-InnoSetupCompiler
if (-not $iscc) {
    Write-Warning "Inno Setup 6 was not found. Install it, or rerun with -SkipInstaller to build only the executables."
    Write-Host "Executables are in: $DistDir"
    exit 0
}

New-Item -ItemType Directory -Force -Path $InstallerOutputDir | Out-Null

Write-Host "Building ZMFF installer with Inno Setup..."
& $iscc "/DSourceDir=$DistDir" "/DOutputDir=$InstallerOutputDir" "installer\ZMFF.iss"
if ($LASTEXITCODE -ne 0) {
    throw "Inno Setup failed with exit code $LASTEXITCODE"
}

Write-Host "Installer created: $(Join-Path $InstallerOutputDir 'ZMFF-Setup.exe')"
