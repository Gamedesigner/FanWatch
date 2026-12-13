@echo off
%windir%\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /target:winexe /platform:x64 /optimize+ /out:FanWatch.exe /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Core.dll /r:System.Management.dll FanWatch.cs Details.cs DetailsForm.cs Authenticode.cs
