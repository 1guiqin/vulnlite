$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "[VulnLite] Generating application icon..."
python scripts\make_icon.py

$dirsearchPath = python -c "import os, dirsearch; print(os.path.dirname(dirsearch.__file__))"
if (-not (Test-Path -LiteralPath $dirsearchPath)) {
    throw "dirsearch is not installed. Run: python -m pip install -r requirements.txt"
}
Write-Host "[VulnLite] dirsearch path: $dirsearchPath"

Write-Host "[VulnLite] Building Windows executable with PyInstaller..."
# A onedir build starts faster and avoids the temporary-extraction failure mode
# that some Windows application-control policies impose on onefile bundles.
# dirsearch uses package-local `lib.*` imports, so include its hook and path.
python -m PyInstaller `
    --noconfirm `
    --clean `
    --onedir `
    --windowed `
    --name VulnLite `
    --icon "resources\icon.ico" `
    --add-data "resources;resources" `
    --hidden-import "PIL._tkinter_finder" `
    --additional-hooks-dir "hooks" `
    --paths "$dirsearchPath" `
    --collect-submodules "dirsearch" `
    --collect-submodules "lib" `
    --collect-data "dirsearch" `
    run.py

if (Test-Path "dist\VulnLite.exe") {
    Remove-Item "dist\VulnLite.exe" -Force
}

Write-Host "[VulnLite] Preparing portable package..."
Copy-Item "packaging\*" "dist\VulnLite\" -Force
if (Test-Path "dist\VulnLite_Portable.zip") {
    Remove-Item "dist\VulnLite_Portable.zip" -Force
}
Compress-Archive -Path "dist\VulnLite" `
    -DestinationPath "dist\VulnLite_Portable.zip" `
    -CompressionLevel Optimal

Write-Host ""
Write-Host "[VulnLite] Build complete."
Write-Host "  Folder : dist\VulnLite\VulnLite.exe"
Write-Host "  ZIP    : dist\VulnLite_Portable.zip  (recommended for distribution)"
