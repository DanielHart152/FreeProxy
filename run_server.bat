@echo off
rem Plain server start (no browser, no pip). Used by start_hidden.vbs / the scheduled task.
cd /d "%~dp0"
python -X faulthandler app.py
