@echo off
title MailForge Pro v1.3 - Tetra Technology
cd /d "%~dp0"
py mailforge-pro.py
if errorlevel 1 (
  echo.
  echo The app did not start. Try: python mailforge-pro.py
  echo If 'py' is not recognized, install Python 3.9+ from python.org
  echo and tick "Add Python to PATH" during install.
  pause
)
