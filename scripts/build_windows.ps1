param(
    [switch]$Test
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Push-Location $RepoRoot
try {
    $cl = Get-Command cl.exe -ErrorAction SilentlyContinue
    if (-not $cl) {
        $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
        if (-not (Test-Path $vswhere)) {
            throw "cl.exe not found in PATH and vswhere.exe was not found."
        }
        $vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if (-not $vsPath) {
            throw "Visual Studio C++ Build Tools (x64) not found."
        }
        $vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
        if (-not (Test-Path $vcvars)) {
            throw "vcvars64.bat not found at $vcvars"
        }

        New-Item -ItemType Directory -Force -Path "build\obj" | Out-Null
        $buildCmd = "`"$vcvars`" >nul && cl.exe /nologo /std:c11 /O2 /W4 /WX /Isrc src\staywire.c src\swfec.c /Fobuild\obj\ /Febuild\staywire.exe ws2_32.lib bcrypt.lib && cl.exe /nologo /std:c11 /O2 /W4 /WX /Isrc src\test_swfec.c src\swfec.c /Fobuild\obj\ /Febuild\test_swfec.exe"
        cmd.exe /c $buildCmd
        if ($LASTEXITCODE -ne 0) {
            throw "MSVC build failed with exit code $LASTEXITCODE"
        }
    } else {
        New-Item -ItemType Directory -Force -Path "build\obj" | Out-Null
        & cl.exe /nologo /std:c11 /O2 /W4 /WX /Isrc src\staywire.c src\swfec.c /Fobuild\obj\ /Febuild\staywire.exe ws2_32.lib bcrypt.lib
        if ($LASTEXITCODE -ne 0) {
            throw "staywire.exe build failed with exit code $LASTEXITCODE"
        }
        & cl.exe /nologo /std:c11 /O2 /W4 /WX /Isrc src\test_swfec.c src\swfec.c /Fobuild\obj\ /Febuild\test_swfec.exe
        if ($LASTEXITCODE -ne 0) {
            throw "test_swfec.exe build failed with exit code $LASTEXITCODE"
        }
    }

    if ($Test) {
        & ".\build\test_swfec.exe"
        if ($LASTEXITCODE -ne 0) {
            throw "test_swfec.exe failed with exit code $LASTEXITCODE"
        }
    }
} finally {
    Pop-Location
}
