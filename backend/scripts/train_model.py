"""训练脚本：读取训练/验证集，训练并保存模型。

用法：
    python scripts/train_model.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from app.config import PROCESSED_DIR  # noqa: E402
from app.model.train import train  # noqa: E402


def main():
    train_path = PROCESSED_DIR / "train.json"
    val_path = PROCESSED_DIR / "val.json"
    if not train_path.exists():
        print("未找到训练集，请先运行: python scripts/make_dataset.py")
        sys.exit(1)
    print("开始训练...")
    meta = train(train_path, val_path if val_path.exists() else None)
    print("训练完成。")
    print(json.dumps(meta, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
