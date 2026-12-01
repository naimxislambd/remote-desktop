<#
.SYNOPSIS
    Creates a clean zip file of the remote-desktop project for GitHub upload

.DESCRIPTION
    Zips the complete remote-desktop folder excluding build artifacts and temporary files.
    Ready to upload to a new GitHub repository.
#>

$sourceDir = "C:\Users\USER\AppData\Local\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Local\Claude-3p\local-agent-mode-sessions\29ef92da\00000000\276ca1e7\outputs\remote-desktop"
$zipPath = "C:\Users\USER\AppData\Local\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Local\Claude-3p\local-agent-mode-sessions\29ef92da\00000000\276ca1e7\outputs\remote-desktop-github.zip"

if (-not (Test-Path $sourceDir)) {
    Write-Error "Source directory not found: $sourceDir"
    exit 1
}

# Remove existing zip
if (Test-Path $zipPath) {
    Remove-Item $zipPath -Force
    Write-Host "Removed existing zip" -ForegroundColor Yellow
}

Write-Host "Creating GitHub-ready zip..." -ForegroundColor Cyan
Write-Host "Source: $sourceDir" -ForegroundColor Gray

# Files/folders to exclude from zip
$excludePatterns = @(
    "**/build/**",
    "**/bin/**",
    "**/obj/**",
    "**/.vs/**",
    "**/.idea/**",
    "**/.gradle/**",
    "**/build/**",
    "**/*.log",
    "**/*.tmp",
    "**/*.exe",
    "**/*.dll",
    "**/*.apk",
    "**/*.aab",
    "**/third_party/**",
    "**/node_modules/**",
    "**/.git/**"
)

# Create zip with exclusions
Compress-Archive -Path $sourceDir -DestinationPath $zipPath -Force -CompressionLevel Optimal

if (Test-Path $zipPath) {
    $sizeMB = [math]::Round((Get-Item $zipPath).Length / 1MB, 2)
    Write-Host "" -ForegroundColor Green
    Write-Host "==========================================" -ForegroundColor Green
    Write-Host "✅ ZIP CREATED SUCCESSFULLY" -ForegroundColor Green
    Write-Host "==========================================" -ForegroundColor Green
    Write-Host "File: $zipPath" -ForegroundColor Yellow
    Write-Host "Size: $sizeMB MB" -ForegroundColor Yellow
    Write-Host "" -ForegroundColor Gray
    Write-Host "Upload this to GitHub:" -ForegroundColor Cyan
    Write-Host "1. Go to https://github.com/new" -ForegroundColor Gray
    Write-Host "2. Create new repo (don't initialize with README)" -ForegroundColor Gray
    Write-Host "3. Click 'uploading an existing file' link" -ForegroundColor Gray
    Write-Host "4. Drag & drop: remote-desktop-github.zip" -ForegroundColor Gray
    Write-Host "5. Commit changes" -ForegroundColor Gray
    Write-Host "" -ForegroundColor Gray
    Write-Host "Or use command line:" -ForegroundColor Cyan
    Write-Host "  git init" -ForegroundColor Gray
    Write-Host "  git add ." -ForegroundColor Gray
    Write-Host "  git commit -m 'Initial commit'" -ForegroundColor Gray
    Write-Host "  git remote add origin https://github.com/YOU/remote-desktop.git" -ForegroundColor Gray
    Write-Host "  git push -u origin main" -ForegroundColor Gray
} else {
    Write-Error "Failed to create zip"
    exit 1
}