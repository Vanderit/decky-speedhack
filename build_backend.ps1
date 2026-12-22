param(
    [string]$Target64 = "x86_64-linux-gnu.2.28",
    [string]$Target32 = "x86-linux-gnu.2.28"
)

$ErrorActionPreference = "Stop"

# Locate zig in PATH, WinGet packages, or Python ziglang module
$zigExe = (Get-Command zig -ErrorAction SilentlyContinue).Source
$usePythonModule = $false
if (-not $zigExe) {
    $candidate = Get-ChildItem -Path "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Filter "zig.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($candidate) { $zigExe = $candidate.FullName }
}
if (-not $zigExe) {
    & python -c "import ziglang" 2>$null
    if ($LASTEXITCODE -eq 0) {
        $usePythonModule = $true
    }
}
if (-not $zigExe -and -not $usePythonModule) {
    throw "Zig not found. Install via 'python -m pip install ziglang' or 'winget install --id zig.zig --exact'."
}

function Invoke-ZigCC {
    param([string[]]$ArgsList)
    if ($usePythonModule) {
        & python -m ziglang cc @ArgsList
    } else {
        & $zigExe cc @ArgsList
    }
    if ($LASTEXITCODE -ne 0) {
        throw "zig cc failed with exit code $LASTEXITCODE"
    }
}

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$outDir = Join-Path $root "backend\out"
$binDir = Join-Path $root "bin"
New-Item -ItemType Directory -Force -Path $outDir, $binDir | Out-Null

# Clean obsolete single-arch filename if present
Remove-Item (Join-Path $outDir "libdecky_speedhack.so"), (Join-Path $binDir "libdecky_speedhack.so") -Force -ErrorAction SilentlyContinue

if ($usePythonModule) {
    Write-Host "Using Zig: python -m ziglang"
} else {
    Write-Host "Using Zig: $zigExe"
}

Write-Host "Building libdecky_speedhack64.so ($Target64)..."
Invoke-ZigCC @(
    "-target", $Target64,
    "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-fvisibility=hidden",
    "$root\backend\src\speedhack.c",
    "-o", "$outDir\libdecky_speedhack64.so",
    "-ldl", "-lpthread"
)

Write-Host "Building libdecky_speedhack32.so ($Target32)..."
Invoke-ZigCC @(
    "-target", $Target32,
    "-march=i686",
    "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-fvisibility=hidden",
    "$root\backend\src\speedhack.c",
    "-o", "$outDir\libdecky_speedhack32.so",
    "-ldl", "-lpthread"
)

Write-Host "Building decky_injector ($Target64)..."
Invoke-ZigCC @(
    "-target", $Target64,
    "-O2", "-Wall", "-Wextra", "-Werror",
    "$root\backend\src\injector.c",
    "-o", "$outDir\decky_injector",
    "-ldl"
)

Copy-Item "$outDir\libdecky_speedhack64.so", "$outDir\libdecky_speedhack32.so", "$outDir\decky_injector" -Destination $binDir -Force
Write-Host "Done! Artifacts written to $outDir and $binDir"
