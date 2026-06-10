# WebGuard 一键启动脚本 (Windows PowerShell)
# 分别在两个新窗口启动后端 (FastAPI) 与前端 (Vite)。

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot

Write-Host "正在启动 WebGuard ..." -ForegroundColor Cyan

# 后端：若无虚拟环境则创建并安装依赖
$backend = Join-Path $root "backend"
$venvPy = Join-Path $backend ".venv\Scripts\python.exe"
if (-Not (Test-Path $venvPy)) {
    Write-Host "首次启动：创建后端虚拟环境并安装依赖..." -ForegroundColor Yellow
    python -m venv (Join-Path $backend ".venv")
    & $venvPy -m pip install --upgrade pip
    & $venvPy -m pip install -r (Join-Path $backend "requirements.txt")
}

# 若模型不存在，自动生成数据并训练
$model = Join-Path $backend "models\classifier.joblib"
if (-Not (Test-Path $model)) {
    Write-Host "未检测到模型，自动生成数据并训练..." -ForegroundColor Yellow
    Push-Location $backend
    & $venvPy scripts\make_dataset.py
    & $venvPy scripts\train_model.py
    Pop-Location
}

Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$backend'; .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000"

# 前端：若无依赖则安装
$frontend = Join-Path $root "frontend"
if (-Not (Test-Path (Join-Path $frontend "node_modules"))) {
    Write-Host "首次启动：安装前端依赖..." -ForegroundColor Yellow
    Push-Location $frontend
    npm install
    Pop-Location
}
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$frontend'; npm run dev"

Write-Host "后端: http://localhost:8000/docs" -ForegroundColor Green
Write-Host "前端: http://localhost:5173" -ForegroundColor Green
