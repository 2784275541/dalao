@echo off
setlocal

rem ===================================================================
rem  大佬 - environment bootstrap (cmd / Anaconda Prompt)
rem
rem  Usage: run this file from "Anaconda Prompt", or double-click it.
rem      bootstrap.bat
rem ===================================================================

cd /d "%~dp0"

set "ENVNAME=dalao"
set "PYVER=3.11"

echo.
echo == 大佬 bootstrap ==
echo    workspace : %CD%
echo    env name  : %ENVNAME%
echo    python    : %PYVER%
echo.

where conda >nul 2>nul
if errorlevel 1 (
    echo [ERROR] conda not found in PATH.
    echo         Open "Anaconda Prompt" from the Start Menu, cd to this folder, and run bootstrap.bat again.
    exit /b 1
)

rem ---- 1/4 check or create env -------------------------------------
echo [1/4] checking conda env ...
set "ENVDUMP=%TEMP%\大佬_envs.txt"
call conda env list > "%ENVDUMP%" 2>nul
findstr /B /C:"%ENVNAME% " "%ENVDUMP%" >nul
if errorlevel 1 (
    echo       creating env %ENVNAME% ...
    call conda create -n %ENVNAME% python=%PYVER% -y
    if errorlevel 1 (
        echo [ERROR] conda create failed.
        exit /b 1
    )
) else (
    echo       env %ENVNAME% already exists, skip.
)

rem ---- 2/4 install dependencies ------------------------------------
echo [2/4] installing dependencies ...
call conda run -n %ENVNAME% python -m pip install --upgrade pip
call conda run -n %ENVNAME% python -m pip install -r requirements.txt
if errorlevel 1 (
    echo [ERROR] pip install failed. Send the output above to the agent.
    exit /b 1
)

rem ---- 3/4 pytest ---------------------------------------------------
echo [3/4] running pytest ...
call conda run -n %ENVNAME% python -m pytest -q
set "PYTEST_CODE=%ERRORLEVEL%"

rem ---- 4/4 kernel selftest ------------------------------------------
echo [4/4] running kernel selftest ...
call conda run -n %ENVNAME% python -m dalao selftest
set "SELFTEST_CODE=%ERRORLEVEL%"

echo.
echo == result ==
echo    pytest   exit code : %PYTEST_CODE%
echo    selftest exit code : %SELFTEST_CODE%
echo.

if not "%PYTEST_CODE%"=="0" (
    echo [WARN] pytest failed. Send the output above to the agent.
    exit /b 1
)
if not "%SELFTEST_CODE%"=="0" (
    echo [WARN] selftest failed. Send the output above to the agent.
    exit /b 1
)

echo Environment ready.
echo.
echo Next steps:
echo    conda activate %ENVNAME%
echo    python -m dalao init
echo    python -m dalao serve --db .dalao\board.db
echo.

endlocal
exit /b 0
