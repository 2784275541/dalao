<#
  大佬 环境引导脚本

  用法（在 Anaconda Prompt 里执行本文件所在目录）：
      powershell -ExecutionPolicy Bypass -File .\bootstrap.ps1

  做四件事：
      1. 检查 / 创建 conda 环境
      2. 安装依赖
      3. 跑 pytest
      4. 跑内核自检
#>

param(
    [string]$EnvName = "dalao",
    [string]$PythonVersion = "3.11"
)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

if (-not (Get-Command conda -ErrorAction SilentlyContinue)) {
    Write-Host "[ERROR] 找不到 conda。请先打开 Anaconda Prompt，再执行本脚本。" -ForegroundColor Red
    exit 1
}

Write-Host "== 1/4 检查 conda 环境 ==" -ForegroundColor Cyan
$envList = (& conda env list) | Out-String
if ($envList -notmatch "(?m)^\s*$EnvName\s") {
    Write-Host "创建环境 $EnvName (python=$PythonVersion) ..."
    conda create -n $EnvName "python=$PythonVersion" -y
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host "环境 $EnvName 已存在，跳过创建。"
}

Write-Host "== 2/4 安装依赖 ==" -ForegroundColor Cyan
conda run -n $EnvName python -m pip install --upgrade pip
conda run -n $EnvName python -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] 依赖安装失败，请把上面的报错发给我。" -ForegroundColor Red
    exit $LASTEXITCODE
}

Write-Host "== 3/4 跑单元测试 ==" -ForegroundColor Cyan
conda run -n $EnvName python -m pytest -q
$pytestCode = $LASTEXITCODE

Write-Host "== 4/4 内核自检 ==" -ForegroundColor Cyan
conda run -n $EnvName python -m dalao selftest
$selfCode = $LASTEXITCODE

Write-Host ""
Write-Host ("pytest 退出码: {0} / selftest 退出码: {1}" -f $pytestCode, $selfCode)
if ($pytestCode -ne 0 -or $selfCode -ne 0) {
    Write-Host "有失败项，请把输出发给我。" -ForegroundColor Yellow
    exit 1
}

Write-Host ""
Write-Host "环境就绪。下一步：" -ForegroundColor Green
Write-Host "  conda activate $EnvName"
Write-Host "  python -m dalao init"
Write-Host "  python -m dalao serve --db .dalao/board.db"
