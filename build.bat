@echo off
setlocal

call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1

if not exist "bin" mkdir "bin"
if not exist "res" mkdir "res"

rc.exe /nologo /fo res\version.res res\version.rc
if %ERRORLEVEL% neq 0 (
    echo [RC_FAILED]
    exit /b 1
)

cl.exe /nologo /O2 /Gy /GL /W4 /EHsc /std:c++17 /Fe:bin\console.exe /Fo:bin\main.obj src\main.cpp res\version.res /link /LTCG /OPT:REF /OPT:ICF /DYNAMICBASE /NXCOMPAT Kernel32.lib User32.lib
if %ERRORLEVEL% equ 0 (
    echo [BUILD_SUCCESS]
) else (
    echo [BUILD_FAILED]
)
