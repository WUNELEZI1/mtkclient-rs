@echo off
setlocal EnableExtensions EnableDelayedExpansion

rem build.bat - convenience wrapper around cargo build for this workspace.
rem
rem Usage: build.bat [-p package] [-t target] [-m mode] [-n] [extra cargo args...]
rem   -p  crate to build: mtkclient-rs ^| mtkvdev ^| all     (default: mtkclient-rs)
rem   -t  rust target triple, e.g. x86_64-pc-windows-msvc   (default: host)
rem   -m  cargo profile: debug ^| release                    (default: release)
rem   -n  dry run: print the cargo command line and exit
rem   -h  show this help
rem
rem Everything after the options is forwarded to cargo build verbatim.
rem
rem Examples:
rem   build.bat
rem   build.bat -p mtkvdev
rem   build.bat -p all -m debug
rem   build.bat -t x86_64-unknown-linux-gnu
rem   build.bat -p mtkclient-rs -m debug --features vdev

cd /d "%~dp0"

set "PKG=mtkclient-rs"
set "TARGET="
set "MODE=release"
set "DRY=0"
set "REST="

if "%~1"=="" goto parsed
if /i "%~1"=="-h" goto usage
if /i "%~1"=="--help" goto usage

:parse
if "%~1"=="" goto parsed
if /i "%~1"=="-p" goto opt_p
if /i "%~1"=="-t" goto opt_t
if /i "%~1"=="-m" goto opt_m
if /i "%~1"=="-n" (set "DRY=1" & shift & goto parse)
set "REST=!REST! %~1"
shift
goto parse

:opt_p
if "%~2"=="" (
    echo build.bat: option -p requires a value
    exit /b 2
)
set "PKG=%~2"
shift
shift
goto parse

:opt_t
if "%~2"=="" (
    echo build.bat: option -t requires a value
    exit /b 2
)
set "TARGET=%~2"
shift
shift
goto parse

:opt_m
if "%~2"=="" (
    echo build.bat: option -m requires a value
    exit /b 2
)
set "MODE=%~2"
shift
shift
goto parse

:parsed
if /i "%PKG%"=="mtkclient-rs" goto pkg_ok
if /i "%PKG%"=="mtkvdev" goto pkg_ok
if /i "%PKG%"=="all" goto pkg_ok
echo build.bat: unknown package "%PKG%" (expected mtkclient-rs, mtkvdev or all)
exit /b 2

:pkg_ok
if /i "%MODE%"=="debug" goto mode_ok
if /i "%MODE%"=="release" goto mode_ok
echo build.bat: unknown mode "%MODE%" (expected debug or release)
exit /b 2

:mode_ok
set "PKGS=%PKG%"
if /i "%PKG%"=="all" set "PKGS=mtkclient-rs mtkvdev"

if "%DRY%"=="0" if not "%TARGET%"=="" (
    where rustup >nul 2>nul
    if !errorlevel! equ 0 (
        echo ==^> ensuring rustup target: %TARGET%
        rustup target add %TARGET%
    ) else (
        echo build.bat: warning: rustup not found; assuming target "%TARGET%" is installed
    )
)

set "ART_EXT=.exe"
if not "%TARGET%"=="" (
    echo %TARGET%| findstr /i "windows" >nul
    if !errorlevel! neq 0 set "ART_EXT="
)

set "OUTBASE=target"
if not "%TARGET%"=="" set "OUTBASE=target\%TARGET%"

for %%P in (%PKGS%) do (
    call :build_one %%P
    if !errorlevel! neq 0 exit /b !errorlevel!
)
exit /b 0

:build_one
set "CMD=cargo build -p %~1"
if not "%TARGET%"=="" set "CMD=!CMD! --target %TARGET%"
if /i "%MODE%"=="release" set "CMD=!CMD! --release"
if not "%REST%"=="" set "CMD=!CMD!%REST%"
if "%DRY%"=="1" (
    echo [dry-run] !CMD!
    rem Reset errorlevel so the caller's success check is not polluted by
    rem earlier helper commands (findstr/where) that may have set it to 1.
    (call )
    goto :eof
)
echo ==^> !CMD!
call !CMD!
if !errorlevel! neq 0 exit /b !errorlevel!
echo     artifact: %OUTBASE%\%MODE%\%~1%ART_EXT%
goto :eof

:usage
echo build.bat - convenience wrapper around cargo build for this workspace.
echo.
echo Usage: build.bat [-p package] [-t target] [-m mode] [-n] [extra cargo args...]
echo   -p  crate to build: mtkclient-rs ^| mtkvdev ^| all     (default: mtkclient-rs)
echo   -t  rust target triple, e.g. x86_64-pc-windows-msvc  (default: host)
echo   -m  cargo profile: debug ^| release                   (default: release)
echo   -n  dry run: print the cargo command line and exit
echo   -h  show this help
echo.
echo Everything after the options is forwarded to cargo build verbatim.
echo.
echo Examples:
echo   build.bat
echo   build.bat -p mtkvdev
echo   build.bat -p all -m debug
echo   build.bat -t x86_64-unknown-linux-gnu
echo   build.bat -p mtkclient-rs -m debug --features vdev
exit /b 0
