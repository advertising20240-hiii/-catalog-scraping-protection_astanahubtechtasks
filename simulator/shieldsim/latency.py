"""МОДЕЛЬ задержки защиты (не измерение!). Все константы — допущения для оценки порядка величины.

Идея: добавка к TTFB = поиск отпечатков на edge + решение из кэша (60 с) либо оценка риска
(агрегация 3 ключей) + для API ещё обращение к хранилищу счётчиков и проверка токена.
Доля попаданий в кэш решений берётся из симуляции, остальное — лог-нормальные распределения.
"""
from __future__ import annotations

import numpy as np

# медиана (мс), sigma лог-нормального распределения — ДОПУЩЕНИЯ
CONST = {
    "edge_fingerprint": (0.15, 0.30),     # извлечение JA4/H2/заголовков на edge
    "decision_cache_hit": (0.25, 0.35),   # in-memory/KV lookup решения
    "risk_eval_on_miss": (2.0, 0.50),     # агрегация признаков по 3 ключам + скоринг
    "counter_store_rtt": (1.0, 0.40),     # обращение к Redis/in-memory за скользящими счётчиками (API)
    "token_verify": (0.3, 0.30),          # HMAC-проверка токена схемы зала
}
TARGET_CACHE_MS = 5.0
TARGET_API_MS = 20.0


def _ln(rng, key, n):
    med, sg = CONST[key]
    return rng.lognormal(np.log(med), sg, n)


def estimate(recs, seed: int = 1) -> dict:
    """recs — записи режима shield. Берём запросы людей и поисковиков."""
    rng = np.random.default_rng([seed, 99])
    out = {"label": "MODEL (assumed constants), not a measurement", "constants_ms": CONST}
    for name, paths in (("cache_path", ("list", "event")), ("api_path", ("prices", "seatmap"))):
        xs = [x for x in recs if x.path in paths and x.group in ("human", "search")]
        n = len(xs)
        if not n:
            out[name] = None
            continue
        hit = np.array([x.cached for x in xs], bool)
        t = _ln(rng, "edge_fingerprint", n) + np.where(hit, _ln(rng, "decision_cache_hit", n),
                                                       _ln(rng, "decision_cache_hit", n) + _ln(rng, "risk_eval_on_miss", n))
        if name == "api_path":
            t = t + _ln(rng, "counter_store_rtt", n) + _ln(rng, "token_verify", n)
        tgt = TARGET_CACHE_MS if name == "cache_path" else TARGET_API_MS
        out[name] = {"requests": n, "decision_cache_hit_rate": float(hit.mean()),
                     "p50_ms": float(np.percentile(t, 50)), "p95_ms": float(np.percentile(t, 95)),
                     "target_ms": tgt, "within_target": bool(np.percentile(t, 95) <= tgt)}
    paths = [v["p95_ms"] for v in (out["cache_path"], out["api_path"]) if v]
    out["latency_overhead_p95"] = {"cache_path_ms": out["cache_path"]["p95_ms"] if out["cache_path"] else None,
                                   "api_path_ms": out["api_path"]["p95_ms"] if out["api_path"] else None}
    hum = [x for x in recs if x.group == "human"]
    out["intentional_t2_delay_share_humans"] = (sum(1 for x in hum if x.delay > 0) / len(hum)) if hum else None
    return out
