param(
    [string]$Version = "1.0.4",
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"
$ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path (Join-Path $ScriptRoot "..")
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $RepoRoot "dist"
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
$PublishDir = Join-Path $ScriptRoot "publish"
if (Test-Path $PublishDir) {
    Remove-Item -Recurse -Force $PublishDir
}

Write-Host "▸ 编译 Windows x64 单文件原生客户端 (v$Version)..." -ForegroundColor Cyan
dotnet publish (Join-Path $ScriptRoot "ClaudeCodeMonitor.csproj") `
    -c Release `
    -r win-x64 `
    --self-contained true `
    -p:PublishSingleFile=true `
    -p:Version=$Version `
    -o $PublishDir

$ExePath = Join-Path $PublishDir "CCMonitor.exe"
if (-not (Test-Path $ExePath)) {
    throw "未找到编译产物: $ExePath"
}

# 1. 打包绿色免安装便携版 (.zip)
$ZipName = "CCMonitor-v$Version-Windows-x64-Portable.zip"
$ZipPath = Join-Path $OutDir $ZipName
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
Write-Host "▸ 生成免安装便携包 $ZipName ..." -ForegroundColor Cyan
Compress-Archive -Path $ExePath -DestinationPath $ZipPath -Force
$ZipHash = (Get-FileHash -Algorithm SHA256 $ZipPath).Hash.ToLower()
"$ZipHash  $ZipName" | Set-Content -Encoding ASCII (Join-Path $OutDir "$ZipName.sha256")

# 2. 若本机或 CI 装有 Inno Setup 6，打包标准安装程序 Setup.exe
$IsccCandidates = @(
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe"
)
$Iscc = $IsccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $Iscc) {
    $Cmd = Get-Command iscc -ErrorAction SilentlyContinue
    if ($Cmd) { $Iscc = $Cmd.Source }
}

if ($Iscc) {
    Write-Host "▸ 使用 Inno Setup 生成标准安装向导包 Setup.exe ..." -ForegroundColor Cyan
    & $Iscc `
        "/DMyAppVersion=$Version" `
        "/DPublishDir=$PublishDir" `
        "/DOutputDir=$OutDir" `
        (Join-Path $ScriptRoot "installer.iss")

    $SetupName = "CCMonitor-v$Version-Windows-x64-Setup.exe"
    $SetupPath = Join-Path $OutDir $SetupName
    if (Test-Path $SetupPath) {
        $SetupHash = (Get-FileHash -Algorithm SHA256 $SetupPath).Hash.ToLower()
        "$SetupHash  $SetupName" | Set-Content -Encoding ASCII (Join-Path $OutDir "$SetupName.sha256")
    }
} else {
    Write-Host "⚠ 未检测到 Inno Setup 6 (ISCC.exe)，仅产出免安装便携版 Portable.zip" -ForegroundColor Yellow
}

Write-Host "✅ Windows Release 构建完成，产物目录: $OutDir" -ForegroundColor Green
Get-ChildItem $OutDir
