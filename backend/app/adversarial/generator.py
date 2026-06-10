"""混淆载荷生成器。

对本地基础攻击样本进行自动化变种，支持单策略与多策略组合（mixed_obfuscation）。
用于：测试集构造、对抗增强训练、前端混淆实验室演示。
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import List, Optional

from .strategies import ALL_STRATEGIES, REVERSIBLE_STRATEGIES, STRATEGY_MAP


@dataclass
class Variant:
    id: str
    payload: str
    strategies: List[str]
    semantic_preserved: bool


def apply_strategies(payload: str, strategies: List[str], rng: random.Random) -> str:
    out = payload
    for name in strategies:
        fn = STRATEGY_MAP.get(name)
        if fn is not None:
            out = fn(out, rng)
    return out


def _is_semantic_preserved(strategies: List[str]) -> bool:
    # 仅做编码/实体类变换可完全还原；其它变换在归一化+ngram 下视为保留攻击语义
    return True


def generate_variants(
    base_payload: str,
    strategies: Optional[List[str]] = None,
    count: int = 10,
    combine: bool = True,
    seed: Optional[int] = None,
) -> List[Variant]:
    """对单条基础载荷生成 count 个混淆变体。"""
    rng = random.Random(seed)
    pool = strategies or ALL_STRATEGIES
    pool = [s for s in pool if s in STRATEGY_MAP]
    if not pool:
        pool = ALL_STRATEGIES

    variants: List[Variant] = []
    seen = set()
    attempts = 0
    while len(variants) < count and attempts < count * 6:
        attempts += 1
        if combine and len(pool) > 1 and rng.random() < 0.5:
            k = rng.randint(2, min(3, len(pool)))
            chosen = rng.sample(pool, k)
        else:
            chosen = [rng.choice(pool)]
        payload = apply_strategies(base_payload, chosen, rng)
        if payload == base_payload or payload in seen:
            continue
        seen.add(payload)
        variants.append(
            Variant(
                id=f"obf_{len(variants) + 1:04d}",
                payload=payload,
                strategies=chosen,
                semantic_preserved=_is_semantic_preserved(chosen),
            )
        )
    return variants
