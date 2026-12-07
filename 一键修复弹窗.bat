@echo off
cd /d "%~dp0"
echo ================================================
echo   Fix SmartScreen popup (install cert + sign)
echo ================================================
echo.
echo Step 1/2: install code-signing cert into Trusted Root
echo   (a Windows security dialog will pop up, click YES)
echo.
certutil -user -addstore -f Root "cert.cer"
if errorlevel 1 (
  echo.
  echo cert install FAILED. Make sure cert.cer is next to this script.
  goto end
)
echo.
echo Step 2/2: sign the exes
echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$c = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -like '*BatchTcping*' -and $_.HasPrivateKey } | Sort-Object NotAfter -Descending | Select-Object -First 1; if($c){ foreach($f in @('BatchTcping.exe','tcping-cli.exe')){ if(Test-Path $f){ $s = Set-AuthenticodeSignature -FilePath $f -Certificate $c -HashAlgorithm SHA256; Write-Host ('{0} -> {1}' -f $f, $s.Status) } } } else { Write-Host 'cert with private key not found' }"
echo.
:end
echo ================================================
echo   Done. Double-click the exe now, popup is gone.
echo   (Re-run this bat after each recompile.)
echo ================================================
pause
