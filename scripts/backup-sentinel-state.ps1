# Backs up Sentinel Desk lab progress (.wrangler\state) into a dated zip.
# Stop the lab (close RUN_SENTINEL_DESK.bat) first so files are not locked.
param(
  [string]$LabPath = "D:\SOC-L1-investigation-lab-main",
  [string]$OutDir  = "$HOME\Documents\sentinel-backups"
)
$state = Join-Path $LabPath ".wrangler\state"
if (-not (Test-Path $state)) { Write-Error "Not found: $state"; exit 1 }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$stamp = Get-Date -Format "yyyy-MM-dd_HHmm"
$zip = Join-Path $OutDir "wrangler-state_$stamp.zip"
Compress-Archive -Path $state -DestinationPath $zip -Force
Write-Host "Backup created: $zip"
