@echo off
cd /d "%~dp0"
if not exist .venv python -m venv .venv
call .venv\Scripts\activate
python -m pip install -r requirements.txt
set BIDREADY_SECRET_KEY=replace-this-with-a-long-random-secret-before-production
python app.py
pause
