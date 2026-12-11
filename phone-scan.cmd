@echo off
rem Purana naam (Phone Inspector zamana) - ab ye Droid Scanner hai.
rem Ye file sirf isliye hai ki purani aadat/command ab bhi chal jaye.
call "%~dp0droid-scanner.cmd" %*
exit /b %errorlevel%
