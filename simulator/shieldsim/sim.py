"""Прогон потока запросов через три режима: baseline, IP-limit, Catalog Shield."""
from __future__ import annotations

import time

from .agents import build_traffic
from .catalog import Catalog
from .config import SimConfig
from .engine import IPLimiter, Knowledge, Shield, baseline_outcome
from .metrics import Rec, compute_metrics, make_rec, per_agent
from .model import Outcome

MODES = ("baseline", "iplimit", "shield")


def make_knowledge(cfg: SimConfig, cat: Catalog | None) -> Knowledge:
    """Что платформа знает сама: популярность (NV6), события повышенного спроса, изменения (RP2), реестр интеграций,
    вместимость событий (лимит анонимных удержаний)."""
    if cat is None:
        return Knowledge(legacy=dict(cfg.legacy_registry))
    return Knowledge(cat.unpopular(), cat.high_demand(cfg.high_demand_top), cat.changes_by_event(), dict(cfg.legacy_registry),
                     cat.capacity())


def metric_kwargs(cat: Catalog) -> dict:
    return {"capacity": cat.capacity(), "d0_changes": cat.d0_changes()}


def run_modes(cfg: SimConfig, reqs, modes=MODES, cat: Catalog | None = None) -> dict:
    """Возвращает {mode: [Rec]}. Для baseline и iplimit класс/риск берутся из теневого (shadow)
    движка — в этих режимах он ничего не блокирует, только размечает (как фаза 0 внедрения)."""
    know = make_knowledge(cfg, cat)
    shadow = Shield(cfg.thresholds, cfg.weights, enforce=False, seed=cfg.seed, know=know)
    shield = Shield(cfg.thresholds, cfg.weights, enforce=True, seed=cfg.seed, know=know) if "shield" in modes else None
    iplim = IPLimiter(cfg.ip_limit_pm) if "iplimit" in modes else None
    out = {m: [] for m in modes}
    need_shadow = "baseline" in modes or "iplimit" in modes
    for r in reqs:
        so = shadow.handle(r) if need_shadow else None
        if "baseline" in modes:
            b = baseline_outcome(r)
            out["baseline"].append(make_rec(r, b, so.cls))
        if iplim is not None:
            o = iplim.handle(r)
            rec = make_rec(r, o, so.cls)
            out["iplimit"].append(rec)
        if shield is not None:
            out["shield"].append(make_rec(r, shield.handle(r)))
    out["_shield_engine"] = shield
    return out


def evaluate(cfg: SimConfig, cat: Catalog, modes=MODES, with_agents=True):
    reqs = build_traffic(cfg, cat)
    t0 = time.time()
    runs = run_modes(cfg, reqs, modes, cat)
    eng = runs.pop("_shield_engine")
    res = {}
    for m in modes:
        res[m] = {"metrics": compute_metrics(runs[m], cat.n, cat.changes, **metric_kwargs(cat))}
        if with_agents:
            res[m]["per_agent"] = per_agent(runs[m], cat.n, cat.changes)
    return reqs, runs, res, eng, time.time() - t0
