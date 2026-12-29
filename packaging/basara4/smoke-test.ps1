# Verifies basara4-windows.zip on a clean Windows host without MSYS2:
# - required binaries, scripts, launcher files and docs exist
# - no copyrighted game files or local user artifacts are bundled
# - bin\basara4-core.exe loads all linked DLLs cleanly with System32-only PATH
# - Sengoku Basara 4.exe opens and stays running
param([Parameter(Mandatory)][string]$Package)
$ErrorActionPreference = 'Stop'

# Strip PATH to Windows defaults so missing DLLs cannot be masked by MSYS2 or toolchains.
$env:PATH = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\WindowsPowerShell\v1.0"
$work = Join-Path ([IO.Path]::GetTempPath()) ("basara4-smoke-" + [guid]::NewGuid())
Expand-Archive -LiteralPath $Package -DestinationPath $work
$tree = Join-Path $work 'basara4-windows'
$failed = @()

if (-not (Test-Path -LiteralPath $tree -PathType Container)) {
    $failed += "expected root folder 'basara4-windows' inside archive"
} else {
    $required = @(
        'Sengoku Basara 4.exe',
        'Play Sengoku Basara 4.cmd',
        'bin\basara4-core.exe',
        'bin\basara4-pad-mapper.exe',
        'bin\basara4-patch-tool.exe',
        'bin\SDL3.dll',
        'scripts\prepare.py',
        'launcher\basara4_launcher.py',
        'launcher\basara4_pkg_patch.py',
        'LICENSE',
        'NOTICE.md'
    )
    foreach ($rel in $required) {
        if (-not (Test-Path -LiteralPath (Join-Path $tree $rel))) {
            $failed += "missing required file: $rel"
        }
    }

    $forbidden = @(
        'eboot.bin', 'sce_module', 'sce_sys', 'savedata', 'cache', '*.log',
        'basara4.ini', 'spartanport.ini', 'settings.json', 'launcher.json',
        'mods.json', 'patches.json', '*.spv', '*.pkg', '*.sprx', '*.prx'
    )
    $found = Get-ChildItem -LiteralPath $tree -Recurse -Force |
        Where-Object { $name = $_.Name; $forbidden | Where-Object { $name -like $_ } }
    if ($found) {
        $failed += "forbidden files present: $($found.FullName -join ', ')"
    }

    # Verify basara4-core.exe starts and exits 0 (missing DLLs fail with 0xC0000135 before main).
    $probe = Start-Process -FilePath (Join-Path $tree 'bin\basara4-core.exe') -ArgumentList '--cpu-features' `
        -NoNewWindow -PassThru -RedirectStandardOutput (Join-Path $work 'probe.log') `
        -RedirectStandardError (Join-Path $work 'probe.err')
    $null = $probe.Handle
    if (-not $probe.WaitForExit(60000)) {
        Stop-Process -Id $probe.Id -Force
        $probe.WaitForExit()
        $failed += 'basara4-core.exe --cpu-features did not finish in 60 s'
    } elseif ($probe.ExitCode -ne 0) {
        $failed += ('basara4-core.exe --cpu-features exited 0x{0:X}' -f $probe.ExitCode)
    }
    Get-Content (Join-Path $work 'probe.log'), (Join-Path $work 'probe.err') -ErrorAction SilentlyContinue

    # Verify basara4-patch-tool.exe loads cleanly without MSYS2 on PATH.
    $patchTool = Start-Process -FilePath (Join-Path $tree 'bin\basara4-patch-tool.exe') -ArgumentList '--help' `
        -NoNewWindow -PassThru -RedirectStandardOutput (Join-Path $work 'patchtool.log') `
        -RedirectStandardError (Join-Path $work 'patchtool.err')
    $null = $patchTool.Handle
    if (-not $patchTool.WaitForExit(30000)) {
        Stop-Process -Id $patchTool.Id -Force
        $patchTool.WaitForExit()
        $failed += 'basara4-patch-tool.exe --help did not finish in 30 s'
    } elseif ($patchTool.ExitCode -ne 0) {
        $failed += ('basara4-patch-tool.exe --help exited 0x{0:X}' -f $patchTool.ExitCode)
    }

    # Verify frozen Tk launcher starts and stays open.
    $launcher = Join-Path $tree 'Sengoku Basara 4.exe'
    $window = Start-Process -FilePath $launcher -PassThru
    Start-Sleep -Seconds 10
    if ($window.HasExited) {
        $failed += "Sengoku Basara 4.exe exited early ($($window.ExitCode)) instead of staying open"
    } else {
        Stop-Process -Id $window.Id -Force
        $window.WaitForExit()
    }
}

Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
if ($failed) {
    $failed | ForEach-Object { Write-Host "FAIL: $_" }
    exit 1
}
Write-Host 'OK: basara4-windows.zip opens cleanly without MSYS2'
