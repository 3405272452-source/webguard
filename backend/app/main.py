"""WebGuard FastAPI 应用入口。

启动时预加载检测模型，保证推理阶段不触网、延迟稳定。
"""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .api import detect, evaluate, health, normalize, obfuscate, samples
from .config import ensure_dirs
from .core.detector import detector


@asynccontextmanager
async def lifespan(app: FastAPI):
    ensure_dirs()
    loaded = detector.load()
    if loaded:
        print("[WebGuard] 模型加载成功:", detector.metadata.get("model_type"))
    else:
        print("[WebGuard] 警告: 未找到模型文件，将仅用规则评分。请先运行训练脚本。")
    yield


app = FastAPI(
    title="WebGuard 检测与对抗评估平台",
    description="面向混淆逃逸的 Web 攻击载荷动态检测与对抗方案",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

for module in (health, detect, normalize, obfuscate, evaluate, samples):
    app.include_router(module.router, prefix="/api")


@app.get("/")
def root():
    return {"service": "webguard", "docs": "/docs", "health": "/api/health"}
