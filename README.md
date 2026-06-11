# 御逸盾（Yuyi）：面向混淆逃逸的 Web 攻击载荷动态检测与对抗评估平台

御逸盾是一套面向**防御**场景的 Web 攻击载荷检测与对抗评估系统。针对传统 WAF / 静态规则
检测容易被**多层编码、HTML 实体化、Unicode 转义、字符串拆分、大小写扰动、注释分割、无效字符插入**
等混淆方式绕过的问题，御逸盾构建了完整的检测与对抗闭环：

```
HTTP 请求 → 请求解析 → 多阶段归一化还原 → 双视图特征提取
        → 规则评分 + 机器学习模型 → 融合判定 → 可解释输出
        ↘ 混淆载荷生成（对抗模拟 / 数据增强）→ 批量评估与报告
```

## 合规声明

本作品仅用于**本地、授权、可控**的实验环境，目标是安全检测、防御研究、模型鲁棒性评估与教学展示。
系统只对输入做**字符串层面的解析与检测，绝不执行任何载荷、不连接外部目标、不发起任何网络请求**。
内置攻击样本均为安全研究领域常见的教学示例，不针对任何真实系统。请勿用于未授权测试或任何违法用途。

## 核心特性

- **多阶段归一化**：迭代式 URL/HTML 实体/Unicode 解码 + 注释折叠 + 噪声剥离 + 空白压缩，把混淆载荷还原到统一形态。
- **双视图特征工程**：同时对「原始文本」和「归一化文本」抽取 29 维统计/编码/语义特征，**混淆行为本身**成为判别信号；叠加字符级 TF-IDF（char_wb，2–4 gram）对大小写/分割/噪声天然鲁棒。
- **规则 + 模型融合**：多分类 LogisticRegression（一次推理给出「是否攻击 + 攻击类型」）与可解释规则评分加权融合。
- **对抗模拟**：9 种混淆策略 + 组合混淆生成器，既用于鲁棒性测试，也用于对抗增强训练。
- **可解释输出**：归一化步骤时间线、关键特征贡献、规则命中、自然语言判定理由。
- **高性能**：单请求端到端检测 **平均 1.03ms，P95 约 1.66ms**，远优于赛题 ≤10ms 约束。
- **可视化平台**：React + Vite + Ant Design 四大页面（概览看板 / 单条检测 / 混淆实验室 / 批量评估）。

## 关键指标（强化难度后实测）

> 测试集已强化：正常侧混入 25%–50% **难负样本**（`select your color`、`{{username}}`、`function(){}` 等
> 合法但“像攻击”的内容）；未知载荷集使用**训练中从未出现的新载荷** + 3–4 重**激进未知混淆** + 合法上下文嵌入。

| 测试集 | 召回率 | 误报率 | F1 | 平均耗时 | P95 |
|---|---|---|---|---|---|
| 基础攻击(无混淆) | 94.29% | 1.39% | 0.9650 | 1.10ms | 1.64ms |
| 基础混淆 | 98.62% | 0.71% | 0.9920 | 0.91ms | 1.47ms |
| 高强度混淆 | 100.00% | 0.70% | 0.9986 | 0.97ms | 1.54ms |
| **未知载荷泛化** | **99.33%** | 0.27% | 0.9965 | 1.09ms | 1.88ms |
| **真实世界测试** | **97.33%** | 10.00% | 0.9669 | 1.41ms | 1.75ms |

消融对比（高强度混淆集）：静态正则基线召回 **5.7%** → 无归一化模型 **59.0%** → 完整御逸盾 **100%**，充分体现归一化与特征融合对鲁棒性的贡献。详见 `docs/测试与验证报告.md`。

## 目录结构

```
御逸盾/                     # 仓库与目录名为 webguard（保持与 Git 远程一致）
├── backend/                FastAPI 后端 + 检测引擎 + 训练/评估脚本
│   ├── app/
│   │   ├── core/           parser / normalizer / feature_extractor / rule_scorer / detector / explainer / pipeline
│   │   ├── adversarial/    混淆策略 strategies / 生成器 generator / 基础语料 payloads
│   │   ├── model/          训练 train / 评估 evaluator / 指标 metrics
│   │   ├── api/            health / detect / normalize / obfuscate / evaluate / samples
│   │   ├── schemas/        Pydantic 请求模型
│   │   └── main.py         应用入口（启动预加载模型）
│   ├── scripts/            make_dataset / train_model / evaluate / ablation / benchmark / smoke_api
│   ├── tests/              pytest 单元 + 性能测试
│   ├── data/  models/  reports/
│   └── requirements.txt
├── frontend/               React + Vite + TypeScript + Ant Design
├── docs/                   设计报告 / 测试报告 / 原创性声明 / 截图
├── start.ps1  start.bat    一键启动脚本
└── README.md
```

## 快速开始

### 方式一：一键启动（Windows）

```powershell
# 在项目根目录执行（首次会自动建虚拟环境、装依赖、生成数据并训练）
./start.ps1
```

启动后访问：前端 http://localhost:5173 ，后端文档 http://localhost:8000/docs 。

### 方式二：手动启动

**环境要求**：Python 3.10+，Node.js 18+。

```bash
# 1. 后端
cd backend
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt   # Windows
# source .venv/bin/activate && pip install -r requirements.txt # macOS/Linux

# 2. 生成数据 + 训练模型（首次必做）
.venv\Scripts\python.exe scripts\make_dataset.py
.venv\Scripts\python.exe scripts\train_model.py

# 3. 启动后端
.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000

# 4. 前端（另开一个终端）
cd frontend
npm install
npm run dev
```

## 复现实验

```bash
cd backend
.venv\Scripts\python.exe scripts\make_dataset.py   # 生成训练/各测试集
.venv\Scripts\python.exe scripts\train_model.py    # 训练并保存模型
.venv\Scripts\python.exe scripts\evaluate.py       # 各测试集指标 + reports/
.venv\Scripts\python.exe scripts\ablation.py       # 消融与基线对比
.venv\Scripts\python.exe scripts\benchmark.py      # 1000 次延迟基准
.venv\Scripts\python.exe -m pytest -q              # 单元 + 性能测试
```

所有报告输出到 `backend/reports/`。

## API 一览

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/health` | 健康检查 + 模型信息 |
| POST | `/api/detect` | 单条检测（含归一化、特征、解释） |
| POST | `/api/normalize` | 仅归一化还原（含步骤日志） |
| GET | `/api/strategies` | 列出混淆策略 |
| POST | `/api/obfuscate` | 生成混淆变体并检测 |
| POST | `/api/evaluate` | 批量评估数据集 |
| GET | `/api/metrics/latest` | 最近一次评估指标 |
| GET | `/api/demo-samples` | 演示样本 |

## 演示流程建议（约 3 分钟）

1. **单条检测**：粘贴「双重URL编码 XSS」示例 → 展示风险等级、归一化还原时间线、关键特征、自然语言解释。
2. **混淆实验室**：对一条 SQL 注入一键生成 10 个混淆变体 → 展示全部被检出、单条耗时 < 2ms。
3. **批量评估**：运行「高强度混淆」与「未知载荷泛化」集 → 展示召回率、误报率、分组柱状图与 P95 耗时。

## 文档

- `docs/设计报告.md`：系统设计、技术方案、模块细节、创新点。
- `docs/测试与验证报告.md`：功能/性能/效果/消融测试与结果分析。
- `docs/原创性声明.md`：原创性与合规声明。
