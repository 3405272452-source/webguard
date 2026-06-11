"""合成数据集生成脚本。

程序化构造训练集与多个测试集（基础攻击 / 基础混淆 / 高强度混淆 / 未知载荷泛化 /
高噪声正常）。基础攻击载荷按 8:2 划分为“训练可见”与“测试保留”，保留集用于评估
对未知载荷的泛化能力。

用法：
    python scripts/make_dataset.py
"""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from app.adversarial.payloads import (  # noqa: E402
    ATTACK_PAYLOADS, HARD_NEGATIVES, NORMAL_NAMES, NORMAL_PATHS,
    NORMAL_USER_AGENTS, NORMAL_WORDS, TEST_ONLY_PAYLOADS,
)
from app.adversarial.strategies import STRATEGY_MAP  # noqa: E402
from app.config import DEMO_DIR, PROCESSED_DIR, ensure_dirs  # noqa: E402

BASIC_STRATEGIES = ["url_encode", "html_entity", "case_randomize", "space_insert", "comment_insert"]
HEAVY_STRATEGIES = ["double_url_encode", "unicode_escape", "noise_insert", "string_split",
                    "case_randomize", "html_entity", "comment_insert"]

# 把混淆载荷塞进看似正常的业务上下文，模拟真实请求中“攻击片段被夹在合法内容里”
CONTEXT_WRAPPERS = [
    "{p}", "{p}", "search={p}", "comment=nice product {p} thanks",
    "redirect=/home?next={p}", "name=John&note={p}", "q={p}&lang=en",
]


def _apply(payload: str, strategies, rng) -> str:
    out = payload
    for name in strategies:
        out = STRATEGY_MAP[name](out, rng)
    return out


def _obfuscate(payload: str, mode: str, rng):
    """返回 (obf_payload, obfuscation_type)。"""
    if mode == "none":
        return payload, "none"
    if mode == "basic":
        strat = rng.choice(BASIC_STRATEGIES)
        return _apply(payload, [strat], rng), strat
    if mode == "aggressive":
        # 组合 3~4 个策略，并有概率塞进合法业务上下文，模拟未知复杂混淆
        k = rng.randint(3, 4)
        strats = rng.sample(HEAVY_STRATEGIES, k)
        obf = _apply(payload, strats, rng)
        if rng.random() < 0.5:
            obf = rng.choice(CONTEXT_WRAPPERS).format(p=obf)
        return obf, "mixed_obfuscation"
    # heavy: 组合 2~3 个策略
    k = rng.randint(2, 3)
    strats = rng.sample(HEAVY_STRATEGIES, k)
    return _apply(payload, strats, rng), "mixed_obfuscation"


def _mk_attack(idx, family, payload, mode, rng):
    obf_payload, obf_type = _obfuscate(payload, mode, rng)
    return {
        "id": f"atk_{idx:06d}",
        "raw_request": obf_payload,
        "input_type": "raw",
        "payload": obf_payload,
        "label": 1,
        "attack_type": family,
        "obfuscation_type": obf_type,
        "source": "synthetic",
        "description": f"{family} payload, mode={mode}",
    }


def _rand_normal_value(rng) -> str:
    kind = rng.randint(0, 9)
    if kind == 0:
        return " ".join(rng.sample(NORMAL_WORDS, rng.randint(1, 3)))
    if kind == 1:
        return str(rng.randint(1, 999999))
    if kind == 2:
        return f"{rng.choice(NORMAL_NAMES)}{rng.randint(1, 99)}@example.com"
    if kind == 3:
        return f"${rng.randint(1, 500)}.{rng.randint(0, 99):02d}"
    if kind == 4:
        color = rng.choice(["blue", "red", "black", "green"])
        size = rng.choice(["S", "M", "L", "XL"])
        return f"{rng.choice(NORMAL_WORDS)} ({color}), size {size}"
    if kind == 5:
        return f"2024-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"
    if kind == 6:
        return "Great product, works well! Rating: 5/5 - highly recommended."
    if kind == 7:
        return json.dumps({"name": rng.choice(NORMAL_NAMES), "qty": rng.randint(1, 5)})
    if kind == 8:
        return f"https://shop.example.com/item?ref=home&id={rng.randint(1, 9999)}"
    return f"{rng.choice(NORMAL_WORDS)}_{rng.randint(2020, 2024)}.pdf"


def _mk_normal(idx, rng, noisy=False, hard=False):
    if hard:
        # 难负样本：命中部分风险 token 或含大量特殊字符，但语义合法
        value = rng.choice(HARD_NEGATIVES)
        return {
            "id": f"nor_{idx:06d}",
            "raw_request": value,
            "input_type": "raw",
            "payload": value,
            "label": 0,
            "attack_type": "normal",
            "obfuscation_type": "none",
            "source": "synthetic",
            "description": "hard negative (benign but attack-like)",
        }
    value = _rand_normal_value(rng)
    if noisy:
        # 加入正常的标点/空白噪声，但不含攻击 token，用于压低误报
        value = value + rng.choice(["  ", " !!", " ...", " :)", " #1", " (v2)"])
    kind = rng.random()
    if kind < 0.6:
        input_type, content = "raw", value
    elif kind < 0.78:
        input_type = "url"
        content = f"{rng.choice(NORMAL_PATHS)}?q={value}&page={rng.randint(1, 20)}"
    elif kind < 0.9:
        input_type = "body"
        content = json.dumps({"keyword": value, "limit": rng.randint(1, 50)}, ensure_ascii=False)
    else:
        input_type = "headers"
        content = f"User-Agent: {rng.choice(NORMAL_USER_AGENTS)}\nAccept: text/html\nReferer: https://example.com"
    return {
        "id": f"nor_{idx:06d}",
        "raw_request": content,
        "input_type": input_type,
        "payload": content,
        "label": 0,
        "attack_type": "normal",
        "obfuscation_type": "noise_insert" if noisy else "none",
        "source": "synthetic",
        "description": "normal request",
    }


def build_attacks(payload_map, modes, rng, start_idx=0):
    samples, idx = [], start_idx
    for family, payloads in payload_map.items():
        for payload in payloads:
            for mode, repeat in modes:
                for _ in range(repeat):
                    samples.append(_mk_attack(idx, family, payload, mode, rng))
                    idx += 1
    return samples, idx


def dedup(samples):
    seen, out = set(), []
    for s in samples:
        key = (s["payload"], s["label"])
        if key in seen:
            continue
        seen.add(key)
        out.append(s)
    return out


def split_payloads(rng, ratio=0.7):
    """按 ratio 划分训练可见 / 测试保留载荷，并把测试专属新载荷并入测试集。"""
    train_map, test_map = {}, {}
    for family, payloads in ATTACK_PAYLOADS.items():
        pool = payloads[:]
        rng.shuffle(pool)
        cut = max(2, int(len(pool) * ratio))
        train_map[family] = pool[:cut]
        # 保留载荷 + 训练中完全未出现的新载荷
        test_map[family] = pool[cut:] + TEST_ONLY_PAYLOADS.get(family, [])
    return train_map, test_map


def write_json(path, data):
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"  写入 {path}  ({len(data)} 条)")


def make_normals(start_idx, n, rng, hard_ratio=0.25, noisy_ratio=0.2):
    """构造一批正常样本，按比例混入难负样本与噪声样本。"""
    out = []
    for i in range(n):
        r = rng.random()
        out.append(_mk_normal(start_idx + i, rng,
                              hard=(r < hard_ratio),
                              noisy=(hard_ratio <= r < hard_ratio + noisy_ratio)))
    return out


def main():
    ensure_dirs()
    rng = random.Random(20260610)
    train_map, test_map = split_payloads(rng)

    print("[1/6] 训练集（增加无混淆攻击样本比例，含难负样本）")
    train_attacks, idx = build_attacks(
        train_map, [("none", 16), ("basic", 8), ("heavy", 6)], rng
    )
    train_normal = make_normals(0, 2600, rng, hard_ratio=0.3, noisy_ratio=0.2)
    train = dedup(train_attacks + train_normal)
    rng.shuffle(train)
    write_json(PROCESSED_DIR / "train.json", train)

    print("[2/6] 验证集（使用 test_map 确保与训练集隔离）")
    val_attacks, idx = build_attacks(test_map, [("basic", 2), ("heavy", 2)], rng, idx)
    val_normal = make_normals(100000, 600, rng)
    val = dedup(val_attacks + val_normal)
    rng.shuffle(val)
    write_json(PROCESSED_DIR / "val.json", val)

    rng_t = random.Random(99)
    print("[3/6] 测试集: 基础攻击 / 基础混淆 / 高强度混淆（使用 test_map 确保隔离）")
    for name, modes in [
        ("test_basic_attack", [("none", 3)]),
        ("test_basic_obf", [("basic", 6)]),
        ("test_heavy_obf", [("heavy", 6)]),
    ]:
        atk, _ = build_attacks(test_map, modes, rng_t, 200000)
        nor = make_normals(300000, len(atk) // 2, rng_t)
        ds = dedup(atk + nor)
        rng_t.shuffle(ds)
        write_json(PROCESSED_DIR / f"{name}.json", ds)

    print("[4/6] 测试集: 未知载荷泛化（保留载荷 + 全新载荷 + 激进未知混淆）")
    unk, _ = build_attacks(test_map, [("none", 2), ("aggressive", 9)], rng_t, 400000)
    unk_nor = make_normals(500000, len(unk) // 2, rng_t, hard_ratio=0.35, noisy_ratio=0.2)
    unknown = dedup(unk + unk_nor)
    rng_t.shuffle(unknown)
    write_json(PROCESSED_DIR / "test_unknown_obf.json", unknown)

    print("[5/6] 测试集: 高噪声 + 难负正常（误报检验）")
    noisy = make_normals(600000, 500, rng_t, hard_ratio=0.5, noisy_ratio=0.5)
    write_json(PROCESSED_DIR / "test_normal_noisy.json", noisy)

    print("[6/6] 默认评估集 + 演示样本")
    pool = []
    for f in ["test_basic_attack", "test_basic_obf", "test_heavy_obf", "test_unknown_obf"]:
        pool += json.loads((PROCESSED_DIR / f"{f}.json").read_text(encoding="utf-8"))
    rng_t.shuffle(pool)
    eval_samples = pool[:1000]
    write_json(DEMO_DIR / "eval_samples.json", eval_samples)

    # 演示样本：每个家族取一个 clean + 一个 heavy，外加正常
    demo = []
    dr = random.Random(7)
    di = 0
    for family, payloads in ATTACK_PAYLOADS.items():
        base = payloads[0]
        demo.append(_mk_attack(di, family, base, "none", dr)); di += 1
        demo.append(_mk_attack(di, family, base, "heavy", dr)); di += 1
    for i in range(6):
        demo.append(_mk_normal(700000 + i, dr))
    write_json(DEMO_DIR / "demo_samples.json", demo)

    print("\n完成。训练集 %d 条，验证集 %d 条。" % (len(train), len(val)))


if __name__ == "__main__":
    main()
