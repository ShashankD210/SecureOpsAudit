@echo off
cd /d "%~dp0"
where py >nul 2>nul && (py -3 app.py & goto :end)
where python >nul 2>nul && (python app.py & goto :end)
echo Python 3.10 or newer was not found. Install it from https://www.python.org/downloads/ and run this file again.
:end
pause
