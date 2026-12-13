"""Запуск: python -m shieldsim.run --out runs/latest [--seed N] [--quick]

Пишет metrics.json, report.md и (если есть matplotlib) PNG-графики. Все числа — симуляция.
"""
from __future__ import annotations

import argparse
import gc
import json
import os
import time
from dataclasses import asdict

from . import latency
from .agents import build_traffic
from .catalog import Catalog
from .config import FarmParams, NaiveParams, SimConfig, StealthParams
from .costmodel import build_cost_model
from .experiments import (adaptive_experiment, d0_side_channel, hold_farm_experiment, ip_limit_sweep, sensitivity,
                          stealth_experiment)
from .signals import SIGNALS
from .metrics import compute_metrics, per_agent
from .sim import MODES, metric_kwargs, run_modes

QUICK_AGENTS = ("human_desktop", "human_mobile_cgnat", "human_power", "googlebot", "yandexbot", "fake_googlebot",
                "partner_api", "partner_widget", "naive_scraper", "headless_residential", "partner_legacy",
                "google_user_fetcher", "stealth_monitor", "human_h3_switch", "human_new_release", "hold_farm")


def run_all(out_dir: str | None, seed: int = 20261213, quick: bool = False, verbose: bool = False) -> dict:
    t00 = time.time()
    gc.disable()   # много короткоживущих объектов: сборщик мусора только тормозит прогон
    try:
        return _run_all(out_dir, seed, quick, verbose, t00)
    finally:
        gc.enable()


def _run_all(out_dir, seed, quick, verbose, t00):
    cfg = SimConfig(seed=seed)
    if quick:
        cfg = cfg.with_(scale=0.15, include=QUICK_AGENTS, naive=NaiveParams(passes=1),
                        stealth=StealthParams(n_sessions=20, n_accounts=5, period_s=21600.0), farm=FarmParams(n_sessions=30))
    cat = Catalog(cfg.seed, cfg.n_events)
    reqs = build_traffic(cfg, cat)
    runs = run_modes(cfg, reqs, MODES, cat)
    eng = runs.pop("_shield_engine")
    modes = {}
    for m in MODES:
        modes[m] = {"metrics": compute_metrics(runs[m], cat.n, cat.changes, **metric_kwargs(cat)), "per_agent": per_agent(runs[m], cat.n, cat.changes)}
    lat = latency.estimate(runs["shield"], seed)
    modes["shield"]["metrics"]["latency_overhead_p95"] = lat["latency_overhead_p95"]
    ipsw = ip_limit_sweep(cat, reqs, (30, 120, 600) if quick else (20, 30, 60, 120, 240, 600))
    if verbose:
        print(f"main done {time.time() - t00:.1f}s, requests={len(reqs)}")
    adaptive = adaptive_experiment(cat, cfg, quick)
    if verbose:
        print(f"adaptive done {time.time() - t00:.1f}s")
    sens = sensitivity(cat, cfg, quick)
    if verbose:
        print(f"sensitivity done {time.time() - t00:.1f}s")
    stealth = stealth_experiment(cat, cfg, quick)
    farm = hold_farm_experiment(cat, cfg, quick)
    if verbose:
        print(f"stealth+farm done {time.time() - t00:.1f}s")
    d0 = d0_side_channel(cat)
    cost = build_cost_model(cfg.thresholds, stealth, adaptive, cat=cat)
    modes["shield"]["metrics"]["event_monitor"] = {k: v for k, v in eng.event_monitor().items() if k != "flagged"}
    modes["shield"]["metrics"]["event_monitor"]["flagged_events"] = len(eng.event_monitor()["flagged"])
    modes["shield"]["metrics"]["engine_counters"] = {k: v for k, v in sorted(eng.stats.items()) if not k.startswith("sig_")}
    modes["shield"]["metrics"]["signals_hit"] = {k[4:]: v for k, v in sorted(eng.stats.items()) if k.startswith("sig_")}
    result = {
        "label": "SIMULATION on synthetic agents. Parameters are assumptions, not measured on Ticketon traffic.",
        "meta": {"seed": seed, "quick": quick, "n_events": cat.n, "requests": len(reqs),
                 "agents": sorted({r.kind for r in reqs}), "ip_limit_pm": cfg.ip_limit_pm},
        "thresholds": asdict(cfg.thresholds),
        "attacker_parameters": {"naive": asdict(cfg.naive), "rotating": asdict(cfg.rotating),
                                "rotating_impersonated": asdict(cfg.rotating_imp), "headless": asdict(cfg.headless),
                                "monitor": asdict(cfg.monitor), "distributed": asdict(cfg.dist),
                                "stealth_monitor": asdict(cfg.stealth), "hold_farm": asdict(cfg.farm)},
        "signal_table": [list(x) for x in SIGNALS],
        "modes": modes,
        "latency_model": lat,
        "ip_limit_sweep": ipsw,
        "adaptive_attacker": adaptive,
        "sensitivity": sens,
        "stealth_monitor": stealth,
        "hold_farm": farm,
        "d0_side_channel": d0,
        "cost_model": cost,
    }
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        with open(os.path.join(out_dir, "metrics.json"), "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=1, sort_keys=True)
        from .report import write_report
        write_report(result, out_dir)
    if verbose:
        print(f"total {time.time() - t00:.1f}s")
    return result


def main():
    ap = argparse.ArgumentParser(description="Catalog Shield: офлайн-симуляция (приложение к проектному документу)")
    ap.add_argument("--out", default="runs/latest")
    ap.add_argument("--seed", type=int, default=20261213)
    ap.add_argument("--quick", action="store_true", help="уменьшенный прогон (для тестов)")
    a = ap.parse_args()
    run_all(a.out, a.seed, a.quick, verbose=True)
    print("written:", os.path.abspath(a.out))


if __name__ == "__main__":
    main()
