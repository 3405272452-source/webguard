@echo off
chcp 65001 >nul
echo 正在启动 WebGuard ...
start powershell -NoExit -Command "cd '%~dp0backend'; if (-Not (Test-Path .venv\Scripts\python.exe)) { python -m venv .venv; .\.venv\Scripts\python.exe -m pip install -r requirements.txt }; if (-Not (Test-Path models\classifier.joblib)) { .\.venv\Scripts\python.exe scripts\make_dataset.py; .\.venv\Scripts\python.exe scripts\train_model.py }; .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
start powershell -NoExit -Command "cd '%~dp0frontend'; if (-Not (Test-Path node_modules)) { npm install }; npm run dev"
echo 后端: http://localhost:8000/docs
echo 前端: http://localhost:5173
