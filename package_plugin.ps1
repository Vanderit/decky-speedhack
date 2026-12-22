$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$pkgJson = Get-Content (Join-Path $root "package.json") -Raw | ConvertFrom-Json
$name = "decky-speedhack"
$version = $pkgJson.version
$outRoot = Join-Path $root "out"
$stageDir = Join-Path $outRoot $name
$zipPath = Join-Path $outRoot "$name-v$version.zip"

# Verify required native binaries exist before packaging
$requiredBins = @("decky_injector", "libdecky_speedhack64.so", "libdecky_speedhack32.so")
foreach ($b in $requiredBins) {
    $bp = Join-Path $root "bin\$b"
    if (-not (Test-Path $bp)) {
        throw "Missing required binary: $bp. Run build_backend.ps1 first."
    }
}

$distJs = Join-Path $root "dist\index.js"
if (-not (Test-Path $distJs)) {
    throw "Missing dist\index.js. Run 'pnpm.cmd run build' first."
}

if (Test-Path $stageDir) { Remove-Item $stageDir -Recurse -Force }
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
New-Item -ItemType Directory -Force -Path $stageDir, (Join-Path $stageDir "dist"), (Join-Path $stageDir "bin") | Out-Null

# Copy frontend bundle only (exclude source maps to keep ZIP small)
Copy-Item $distJs -Destination (Join-Path $stageDir "dist\index.js") -Force

foreach ($b in $requiredBins) {
    Copy-Item (Join-Path $root "bin\$b") -Destination (Join-Path $stageDir "bin\$b") -Force
}

Copy-Item (Join-Path $root "main.py"), (Join-Path $root "package.json"), (Join-Path $root "plugin.json"), (Join-Path $root "LICENSE") -Destination $stageDir -Force

if (Test-Path (Join-Path $root "README.md")) {
    Copy-Item (Join-Path $root "README.md") -Destination $stageDir -Force
}

# Build POSIX-compliant ZIP using Python (PowerShell 5.1 Compress-Archive writes '\' separators
# which break Decky Loader's `file.endswith("/plugin.json") and file.count("/") == 1` check on Linux).
& python -c @"
import os, pathlib, time, zipfile

stage = pathlib.Path(r'$stageDir')
zip_path = pathlib.Path(r'$zipPath')
prefix = '$name'
now = time.localtime()[:6]

def make_dir_info(arcname):
    zi = zipfile.ZipInfo(arcname, date_time=now)
    zi.create_system = 3  # Unix
    zi.external_attr = (0o40755 << 16) | 0x10
    zi.compress_type = zipfile.ZIP_STORED
    return zi

with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    dirs = [f'{prefix}/']
    files = []
    for item in sorted(stage.rglob('*')):
        rel = item.relative_to(stage).as_posix()
        if item.is_dir():
            dirs.append(f'{prefix}/{rel}/')
        elif item.is_file():
            files.append((item, f'{prefix}/{rel}'))

    for d in sorted(set(dirs)):
        zf.writestr(make_dir_info(d), b'')

    for src, arcname in files:
        mode = 0o100755 if arcname.startswith(f'{prefix}/bin/') else 0o100644
        zi = zipfile.ZipInfo(arcname, date_time=now)
        zi.create_system = 3  # Unix
        zi.external_attr = mode << 16
        zi.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(zi, src.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
"@

if ($LASTEXITCODE -ne 0) {
    throw "Failed to create POSIX ZIP archive (exit code $LASTEXITCODE)"
}

Write-Host "Packaged: $zipPath"
