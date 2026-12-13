@echo off
"%windir%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /platform:x64 /main:SafetyTests /out:SafetyTests.exe /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Core.dll /r:System.Management.dll FanWatch.cs Details.cs DetailsForm.cs Authenticode.cs SafetyTests.cs
if errorlevel 1 exit /b 1
SafetyTests.exe
