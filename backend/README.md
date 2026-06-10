# WebGuard 后端

FastAPI 检测引擎 + 训练 / 评估 / 对抗脚本。

## 安装

```bash
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## 常用命令

```bash
.venv\Scripts\python.exe scripts\make_dataset.py   # 生成训练集与各测试集
.venv\Scripts\python.exe scripts\train_model.py    # 训练并保存模型工件
.venv\Scripts\python.exe scripts\evaluate.py       # 多测试集评估 + 报告
.venv\Scripts\python.exe scripts\ablation.py       # 消融与基线对比
.venv\Scripts\python.exe scripts\benchmark.py      # 延迟基准
.venv\Scripts\python.exe scripts\smoke_api.py      # API 冒烟测试
.venv\Scripts\python.exe -m pytest -q              # 单元 + 性能测试
.venv\Scripts\python.exe -m uvicorn app.main:app --port 8000   # 启动服务
```

## 模型工件（`models/`）

| 文件 | 说明 |
|---|---|
| `vectorizer.joblib` | 字符级 TF-IDF 向量器 |
| `scaler.joblib` | 数值特征标准化器 |
| `classifier.joblib` | 多分类 LogisticRegression |
| `metadata.json` | 特征名、类别、维度、训练信息 |

## 检测流程

`app/core/pipeline.py` 编排：parser → normalizer → feature_extractor → rule_scorer → detector → explainer。
训练（`model/train.py`）、推理（API）、评估（`model/evaluator.py`）共用同一归一化与特征逻辑，保证口径一致。
