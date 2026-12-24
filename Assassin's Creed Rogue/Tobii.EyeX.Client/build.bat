@echo off
setlocal
REM Сборка из "x64 Native Tools Command Prompt for VS 2022"

python gen_def.py exports.txt Tobii.EyeX.Client.def
if errorlevel 1 goto :err

cl /nologo /LD /EHsc /std:c++17 /O2 /W3 ^
   emulator.cpp ^
   /link /DEF:Tobii.EyeX.Client.def ^
         /OUT:Tobii.EyeX.Client.dll ^
         /MACHINE:X64
if errorlevel 1 goto :err

echo.
echo [OK] Tobii.EyeX.Client.dll собран
dumpbin /exports Tobii.EyeX.Client.dll | find /c "  " 
exit /b 0

:err
echo [!] Ошибка сборки
exit /b 1