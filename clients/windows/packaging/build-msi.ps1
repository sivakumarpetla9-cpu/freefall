<#
.SYNOPSIS
  Build the Freefall MSI for Windows x64: the client and the bundled brain.

.DESCRIPTION
  1. cargo build --locked --release of freefall-windows.
  2. A standalone CPython (python-build-standalone "install_only" archive for
     x86_64-pc-windows-msvc), checked against the SHA-256 you pass.
  3. The brain installed into it from this checkout with its exactly pinned
     dependencies, wheels only (pip --only-binary=:all:).
  4. WiX Toolset 5 (pinned) builds out\Freefall-<version>-x64.msi.

  It builds a file. It does not sign, upload or publish anything.
  Not run on a real machine yet (see ..\README.md).

.EXAMPLE
  pwsh clients/windows/packaging/build-msi.ps1 -PythonUrl <archive URL> -PythonSha256 <hex>
#>
param(
  [Parameter(Mandatory = $true)] [string] $PythonUrl,
  [Parameter(Mandatory = $true)] [ValidatePattern('^[0-9a-fA-F]{64}$')] [string] $PythonSha256,
  [string] $Version = "0.2.0",
  [string] $WixVersion = "5.0.2",
  [string] $PythonArchive = "",
  [string] $Wheelhouse = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$Here = $PSScriptRoot
$Root = (Resolve-Path -LiteralPath (Join-Path $Here "..\..\..")).Path
$Out = Join-Path $Here "out"
$Stage = Join-Path $Out "stage"

if (Test-Path -LiteralPath $Stage) { Remove-Item -LiteralPath $Stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path (Join-Path $Stage "bin"), (Join-Path $Stage "brain") | Out-Null

Write-Host "1/4 client (release)"
# No build-machine paths in the binary: panic locations name the checkout
# and the cargo registry (which holds the user name); map both to neutral names.
$CargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME ".cargo" }
$PreviousRustFlags = $env:RUSTFLAGS
try {
  $env:RUSTFLAGS = "--remap-path-prefix=$Root=freefall --remap-path-prefix=$CargoHome=cargo"
  cargo build --locked --release --manifest-path (Join-Path $Root "clients\Cargo.toml") -p freefall-windows --bin freefall-windows
  if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
} finally {
  $env:RUSTFLAGS = $PreviousRustFlags
}
$TargetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $Root "clients\target" }
Copy-Item -LiteralPath (Join-Path $TargetDir "release\freefall-windows.exe") -Destination (Join-Path $Stage "bin")

Write-Host "2/4 standalone Python, checked"
$Archive = Join-Path $Out "python.tar.gz"
if ($PythonArchive) {
  Copy-Item -LiteralPath $PythonArchive -Destination $Archive -Force
} else {
  Invoke-WebRequest -Uri $PythonUrl -OutFile $Archive -UseBasicParsing
}
$Actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $Archive).Hash
if ($Actual -ne $PythonSha256.ToUpperInvariant()) { throw "Python archive SHA-256 is $Actual, expected $PythonSha256" }
tar -xzf $Archive -C (Join-Path $Stage "brain")
if ($LASTEXITCODE -ne 0) { throw "cannot extract the Python archive" }
$Python = Join-Path $Stage "brain\python\python.exe"
if (-not (Test-Path -LiteralPath $Python)) { throw "the archive has no python\python.exe (use an install_only build)" }

Write-Host "3/4 brain and its pinned dependencies (wheels only)"
$PyDir = Join-Path $Stage "brain\python"
$PipArgs = @("-I", "-m", "pip", "install", "--disable-pip-version-check", "--no-cache-dir", "--no-compile", "--no-warn-script-location", "--only-binary=:all:")
if ($Wheelhouse) {
  $PipArgs += @("--no-index", "--find-links", $Wheelhouse)
}
$PipArgs += $Root
& $Python @PipArgs
if ($LASTEXITCODE -ne 0) { throw "pip install of the brain failed" }
# Strip this machine's paths, as the macOS DMG build does:
# - direct_url.json records the checkout this was installed from (file:///...);
# - console-script launchers in Scripts\ embed the build-time python.exe path
#   (the brain runs as `python.exe -m freefall.cli`, pip as `python -m pip`);
# - byte-code is compiled once here with the stage folder stripped (-s) and a
#   neutral prefix (-p), and unchecked-hash so it stays valid wherever it lands.
#   -B and -f, as the macOS DMG build does: -I ignores PYTHONDONTWRITEBYTECODE,
#   so the modules compileall and its workers import would be cached with full
#   paths first and then skipped as up to date.
Get-ChildItem -LiteralPath (Join-Path $PyDir "Lib\site-packages") -Recurse -Filter "direct_url.json" | Remove-Item -Force
$Scripts = Join-Path $PyDir "Scripts"
if (Test-Path -LiteralPath $Scripts) { Remove-Item -LiteralPath $Scripts -Recurse -Force }
Get-ChildItem -LiteralPath $PyDir -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force
& $Python -I -B -m compileall -f -q -j 0 --invalidation-mode unchecked-hash -s $PyDir -p "brain\python" (Join-Path $PyDir "Lib")
if ($LASTEXITCODE -ne 0) { throw "compileall failed" }
& $Python -I -B -c "import freefall, sys; print('brain', freefall.__name__, sys.version)"
if ($LASTEXITCODE -ne 0) { throw "the bundled brain does not import" }
Copy-Item -LiteralPath (Join-Path $Here "freefall-brain.cmd") -Destination $Stage
Copy-Item -LiteralPath (Join-Path $Root "LICENSE") -Destination (Join-Path $Stage "LICENSE.txt")

# Nothing in the package may name the checkout or the stage folder: fail the
# build if any file does. The cargo home (the build user's profile) is checked
# in the files we build ourselves: the client, the brain's own package, its
# dist-info and the launcher. Not in the prebuilt PyPI wheels: their Rust
# extensions (cryptography, pydantic-core, rpds-py) are built by their
# maintainers on GitHub-hosted runners and carry that runner's
# C:\Users\runneradmin\.cargo paths, the same string as this runner's cargo
# home but not this machine.
$Needles = @($Root, $Stage) | ForEach-Object { $_; $_.Replace('\', '/') } | Select-Object -Unique
$CargoNeedles = @($CargoHome) | ForEach-Object { $_; $_.Replace('\', '/') } | Select-Object -Unique
$SitePackages = Join-Path $PyDir "Lib\site-packages"
$Own = @(Get-ChildItem -LiteralPath (Join-Path $Stage "bin") -Recurse -File) +
  @(Get-ChildItem -LiteralPath $SitePackages -Directory | Where-Object { $_.Name -eq "freefall" -or $_.Name -like "freefall-*.dist-info" } |
    Get-ChildItem -Recurse -File) +
  @(Get-Item -LiteralPath (Join-Path $Stage "freefall-brain.cmd"))
if ($Own.Count -lt 3) { throw "the files to check for the cargo home were not found" }
$Hits = @(Get-ChildItem -LiteralPath $Stage -Recurse -File | Select-String -SimpleMatch -Pattern $Needles -List) +
  @($Own | Select-String -SimpleMatch -Pattern $CargoNeedles -List)
if ($Hits) {
  $Hits | ForEach-Object { Write-Host "build path in: $($_.Path)" }
  throw "build-machine paths left in the package (see above)"
}

Write-Host "4/4 MSI (WiX $WixVersion)"
# Keep each pin in its own directory so changing -WixVersion or building
# another release cannot silently reuse the previous wix.exe.
$Tools = Join-Path $Out ("tools\wix-" + [Uri]::EscapeDataString($WixVersion))
if (-not (Test-Path -LiteralPath (Join-Path $Tools "wix.exe"))) {
  dotnet tool install --tool-path $Tools wix --version $WixVersion
  if ($LASTEXITCODE -ne 0) { throw "cannot install WiX $WixVersion" }
}
$Msi = Join-Path $Out "Freefall-$Version-x64.msi"
& (Join-Path $Tools "wix.exe") build (Join-Path $Here "Freefall.wxs") -arch x64 -d "Version=$Version" -d "StageDir=$Stage" -o $Msi
if ($LASTEXITCODE -ne 0) { throw "wix build failed" }

$Hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Msi).Hash
Write-Host "built $Msi"
Write-Host "sha256 $Hash"
Write-Host "Not signed and not published. Install for a test with: msiexec /i `"$Msi`""
