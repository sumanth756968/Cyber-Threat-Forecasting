@echo off
title Cognitive Cybersecurity - Flask Server
echo. 
echo.
echo Starting Flask development server...
echo.
echo Installing dependencies...
python -m pip install -r requirements.txt -q

echo.
echo Initializing database...
python -c "from app.models.database import init_db; init_db()" 2>nul

echo.
echo ================================================
echo Server starting on: http://localhost:5000
echo ================================================
echo.
echo Login with:
echo   Username: admin
echo   Password: admin123
echo.
echo Press Ctrl+C to stop the server
echo.

python app.py
