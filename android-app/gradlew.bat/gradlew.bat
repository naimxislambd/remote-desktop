@echo off
REM MyControl Power — Gradle launcher (Windows).
REM Requires Gradle 8.5+ on PATH and a JDK 17+. Usage: gradlew.bat assembleDebug
where gradle >nul 2>&1
if %ERRORLEVEL%==0 (
    gradle %*
    exit /b %ERRORLEVEL%
)
echo ERROR: Gradle 8.5+ is required on PATH (with a JDK 17+). See README.md.
exit /b 1
