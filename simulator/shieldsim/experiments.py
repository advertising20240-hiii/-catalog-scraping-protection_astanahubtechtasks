"""Эксперименты: адаптивный атакующий, чувствительность порогов, свип IP-лимита.

Всё — симуляция на синтетическом трафике. Цифры — не прогноз для Ticketon.
"""
from __future__ import annotations

from dataclasses import replace
from math import ceil
from statistics import median

from .agents import build_traffic
from .catalog import Catalog
from .config import FarmParams, HeadlessParams, SimConfig, StealthParams, Thresholds
from .engine import IPLimiter, Shield, baseline_outcome
from .metrics import compute_metrics, freshness_lag, make_rec
from .model import EXACT_TIERS, PRECISE_TIERS
from .sim import make_knowledge, metric_kwargs

BG = ("human_desktop", "human_mobile_cgnat", "human_power", "googlebot")


def _shield_recs(cfg: SimConfig, reqs, cat: Catalog | None = None, want_engine: bool = False):
    sh = Shield(cfg.thresholds, cfg.weights, True, cfg.seed, make_knowledge(cfg, cat))
    recs = [make_rec(r, sh.handle(r)) for r in reqs]
    return (recs, sh) if want_engine else recs


def attacker_stats(recs, kind: str, n_events: int, changes: list) -> dict:
    xs = [x for x in recs if x.kind == kind]
    if not xs:
        return {}
    active_h = max((xs[-1].t - xs[0].t) / 3600.0, 1.0 / 60)
    ex_ev = {x.event for x in xs if x.status == 200 and x.tier in EXACT_TIERS and x.event is not None}
    pr_ev = {x.event for x in xs if x.status == 200 and x.tier in PRECISE_TIERS and x.event is not None}
    fetch: dict = {}
    for x in xs:
        if x.status == 200 and x.tier in EXACT_TIERS and x.event is not None:
            fetch.setdefault(x.event, []).append((x.t, x.t if x.data_t is None else x.data_t))
    h = len(ex_ev) / active_h
    n = len(xs)
    return {
        "requests": n,
        "active_hours": active_h,
        "requests_per_hour": n / active_h,
        "pages_per_hour": sum(1 for x in xs if x.path == "event") / active_h,
        "events_exact": len(ex_ev),
        "coverage_exact": len(ex_ev) / n_events,            # точные цены (D1-A, D1-F, D2)
        "events_precise": len(pr_ev),
        "coverage_precise": len(pr_ev) / n_events,          # свежие (D1-F, D2)
        "events_d2": len({x.event for x in xs if x.status == 200 and x.tier in ("D2", "D2s") and x.event is not None}),
        "exact_events_per_hour": h,
        "hours_to_cover_catalog": (n_events / h) if h > 0 else None,
        "freshness_lag_s": freshness_lag(fetch, changes),
        "share_blocked_T4": sum(1 for x in xs if x.level == "T4" and x.status in (403, 429)) / n,
        "share_challenged_T3": sum(1 for x in xs if x.challenged) / n,
        "share_classified_bot": sum(1 for x in xs if x.cls in ("suspected_bot", "confirmed_bot")) / n,
        "captchas_solved": sum(1 for x in xs if x.captcha and x.status == 200),
        "captchas_shown": sum(1 for x in xs if x.captcha),
        "share_ok_with_exact_data": sum(1 for x in xs if x.status == 200 and x.tier in EXACT_TIERS) / n,
        "share_login_offer": sum(1 for x in xs if x.login_offer) / n,
        "max_risk": max(x.risk for x in xs),
        "holds_attempts": sum(1 for x in xs if x.path == "hold"),
        "holds_granted": sum(1 for x in xs if x.hold == "granted"),
    }


LADDER = [
    ("S0 по умолчанию", HeadlessParams()),
    ("S1 медленнее (6 стр/мин)", HeadlessParams(pages_per_min=6.0)),
    ("S2 медленно + мимикрия", HeadlessParams(pages_per_min=3.0, stealth=0.8, load_static_prob=0.8,
                                              fake_input_prob=0.7, rotate_pages=60, jitter_cv=0.6)),
    ("S3 полная мимикрия", HeadlessParams(pages_per_min=1.5, stealth=0.97, load_static_prob=0.9,
                                          fake_input_prob=0.9, rotate_pages=40, jitter_cv=0.8)),
    ("S4 S3 + имитация покупки + ферма капч", HeadlessParams(pages_per_min=1.5, stealth=0.97, load_static_prob=0.9,
                                                             fake_input_prob=0.9, rotate_pages=40, jitter_cv=0.8,
                                                             fake_purchase_start=True, seatmaps_per_session=25,
                                                             captcha_solve_p=0.8)),
]
RATES = [240.0, 60.0, 30.0, 15.0, 7.5]
RATE_BASE = HeadlessParams(stealth=0.8, load_static_prob=0.5, fake_input_prob=0.3, rotate_pages=100, jitter_cv=0.5)


def adaptive_experiment(cat: Catalog, base: SimConfig, quick: bool = False) -> dict:
    scale = 0.1 if quick else 0.15
    kind = "headless_residential"
    cfg0 = base.with_(scale=scale, include=BG + (kind,))

    def one(hp):
        cfg = cfg0.with_(headless=hp)
        reqs = build_traffic(cfg, cat)
        recs = _shield_recs(cfg, reqs, cat)
        s = attacker_stats(recs, kind, cat.n, cat.changes)
        s["sessions_used"] = len({r.sid for r in reqs if r.kind == kind and r.sid})
        b = attacker_stats([make_rec(r, baseline_outcome(r)) for r in reqs], kind, cat.n, cat.changes)
        m = compute_metrics(recs, cat.n, cat.changes, **metric_kwargs(cat))
        hum = {k: m[k] for k in ("human_challenge_rate", "human_block_rate", "human_fpr", "human_fpr_all_sessions", "seo_ok")}
        return {"shield": s, "baseline_same_behaviour": b, "humans_in_same_run": hum, "params": dict(hp.__dict__)}

    ladder = {}
    for name, hp in (LADDER[:2] + LADDER[3:4] if quick else LADDER):
        ladder[name] = one(hp)
    rates = {}
    for r in (RATES[::2] if quick else RATES):
        rates[str(r)] = one(replace(RATE_BASE, pages_per_min=r))
    ref = min(v["baseline_same_behaviour"]["hours_to_cover_catalog"] for v in rates.values()
              if v["baseline_same_behaviour"].get("hours_to_cover_catalog"))
    for sc in list(ladder.values()) + list(rates.values()):
        s, b = sc["shield"], sc["baseline_same_behaviour"]
        h = s.get("hours_to_cover_catalog")
        hb = b.get("hours_to_cover_catalog")
        sc["cost_multiplier_vs_same_behaviour"] = (h / hb) if (h and hb) else None
        sc["cost_multiplier_vs_fastest_unprotected"] = (h / ref) if h else None
        sc["reference_fastest_unprotected_hours"] = ref
    return {"label": "SIMULATION: headless-on-residential attacker adapts; open-loop streams, human background scaled",
            "ladder": ladder, "rate_sweep": rates}


# ------------------------------------------------------------------ чувствительность
SWEEP_INCLUDE = BG + ("headless_residential", "distributed_scraper", "price_monitor")


def _sens_point(cfg: SimConfig, cat: Catalog) -> dict:
    reqs = build_traffic(cfg, cat)
    recs = _shield_recs(cfg, reqs, cat)
    m = compute_metrics(recs, cat.n, cat.changes, **metric_kwargs(cat))
    keys = ("human_challenge_rate", "human_block_rate", "human_fpr", "human_fpr_all_sessions", "human_limited_rate",
            "human_captcha_rate", "catalog_coverage_bot", "catalog_coverage_bot_precise", "catalog_coverage_bot_exact",
            "records_leaked_d2", "scrape_share_served", "seo_ok")
    return {k: m[k] for k in keys}


def sensitivity(cat: Catalog, base: SimConfig, quick: bool = False) -> dict:
    scale = 0.1 if quick else 0.15
    hp = HeadlessParams(fake_purchase_start=True, seatmaps_per_session=25)   # D2-чувствительный сценарий
    cfg0 = base.with_(scale=scale, include=SWEEP_INCLUDE, headless=hp)
    th = base.thresholds
    sweeps = {
        "risk_band_shift": ("сдвиг границ риска (все пороги, баллы)", [-30, -20, -10, 0, 10],
                            lambda v: replace(cfg0, thresholds=th.shifted(v))),
        "human_limit_pm": ("лимит страниц/мин на человека (всплеск = 2x)", [5, 10, 20, 60],
                           lambda v: replace(cfg0, thresholds=replace(th, human_limit_pm=v, human_burst_pm=2 * v))),
        "seatmap_quota_hour": ("квота сеансов схемы зала/час, анонимная сессия", [3, 10, 30, 120],
                               lambda v: replace(cfg0, thresholds=replace(th, seatmap_quota_hour=v))),
    }
    if quick:
        sweeps["risk_band_shift"] = (sweeps["risk_band_shift"][0], [-20, 0, 20], sweeps["risk_band_shift"][2])
        sweeps["human_limit_pm"] = (sweeps["human_limit_pm"][0], [20, 60], sweeps["human_limit_pm"][2])
        sweeps["seatmap_quota_hour"] = (sweeps["seatmap_quota_hour"][0], [3, 30], sweeps["seatmap_quota_hour"][2])
    out = {"label": "SIMULATION: sensitivity of trade-off human_challenge_rate vs catalog_coverage_bot", "sweeps": {}}
    for key, (desc, vals, mk) in sweeps.items():
        pts = []
        for v in vals:
            pts.append({"value": v, **_sens_point(mk(v), cat)})
        out["sweeps"][key] = {"description": desc, "default": {"risk_band_shift": 0, "human_limit_pm": 60,
                                                              "seatmap_quota_hour": 10}[key], "points": pts}
    return out


# (ключ, заголовок, вариант, переопределения параметров)
STEALTH_VARIANTS = (("anonymous", "анонимный (44 сессии, весь каталог, опрос 3 ч)", "anonymous", {}),
                    ("accounts", "9 аккаунтов с подтверждённым телефоном (опрос 3 ч)", "accounts", {}),
                    ("fake_purchase", "анонимный + попытки удержать места перед опросом схемы (опрос 3 ч)", "fake_purchase", {}),
                    ("one_account_top150", "1 дешёвый аккаунт с телефоном опрашивает топ-150 событий каждые 6 мин", "accounts",
                     {"n_accounts": 1, "events_subset": 150, "period_s": 360.0, "jitter": 0.1, "popular_first": True}),
                    ("probe_30min", "зонд: 8 анонимных сессий, 240 событий, опрос 30 мин", "anonymous",
                     {"n_sessions": 8, "events_subset": 240, "period_s": 1800.0}),
                    ("probe_5min", "зонд: 1 анонимная сессия, 30 событий, опрос 5 мин", "anonymous",
                     {"n_sessions": 1, "events_subset": 30, "period_s": 300.0}))


def stealth_experiment(cat: Catalog, base: SimConfig, quick: bool = False) -> dict:
    """Стелс-монитор в трёх вариантах: без защиты / с лимитом по IP / Catalog Shield; люди в фоне (масштаб 0.3)."""
    kind = "stealth_monitor"
    cfg0 = base.with_(scale=0.15 if quick else 0.3, include=BG + (kind,))
    out = {"label": "SIMULATION: stealth price monitor (real Chrome fingerprint, human pacing, residential ASN, 44 sessions / 9 accounts "
                    "split the catalog, periodic polling every 3 h in the simulation)", "variants": {}}
    for name, title, var, ov in STEALTH_VARIANTS[:2] + STEALTH_VARIANTS[4:5] if quick else STEALTH_VARIANTS:
        cfg = cfg0.with_(stealth=replace(base.stealth, variant=var, **ov))
        reqs = build_traffic(cfg, cat)
        recs, sh = _shield_recs(cfg, reqs, cat, want_engine=True)
        base_recs = [make_rec(r, baseline_outcome(r)) for r in reqs]
        lim = IPLimiter(cfg.ip_limit_pm)
        lim_recs = [make_rec(r, lim.handle(r)) for r in reqs]
        m = compute_metrics(recs, cat.n, cat.changes, **metric_kwargs(cat))
        evm = sh.event_monitor()
        targets = {r.event for r in reqs if r.kind == kind and r.event is not None}
        fl = set(evm["flagged"])
        out["variants"][name] = {
            "title": title, "params": dict(cfg.stealth.__dict__),
            "shield": attacker_stats(recs, kind, cat.n, cat.changes),
            "baseline_same_behaviour": attacker_stats(base_recs, kind, cat.n, cat.changes),
            "iplimit": attacker_stats(lim_recs, kind, cat.n, cat.changes),
            "sessions_used": len({r.sid for r in reqs if r.kind == kind and r.sid}),
            "humans_in_same_run": {k: m[k] for k in ("human_challenge_rate", "human_block_rate", "human_fpr", "human_purchasers", "seo_ok",
                                                     "human_seatmap_login_offer_share")},
            "event_monitor": {"flagged_events": len(fl), "flagged_true_targets": len(fl & targets), "target_events": len(targets),
                              "d1_requests": evm["d1_requests"], "views": evm["views"], "purchase_starts": evm["purchase_starts"]},
            "engine_counters": {k: v for k, v in sorted(sh.stats.items()) if not k.startswith("sig_")},
            "signals_hit": {k[4:]: v for k, v in sorted(sh.stats.items()) if k.startswith("sig_")},
        }
    return out


HOLD_FARM_VARIANTS = (
    ("anon_cheap", "150 анонимных сессий держат места на 6 популярных событиях малой вместимости (по 10 мест)", {}),
    ("anon_high_demand", "те же 150 анонимных сессий на событиях повышенного спроса", {"target": "high_demand"}),
    ("accounts_high_demand", "20 аккаунтов с подтверждённым телефоном, по 2 удержания, события повышенного спроса",
     {"n_sessions": 20, "target": "high_demand", "use_accounts": True, "slots": 2}),
)


def hold_farm_experiment(cat: Catalog, base: SimConfig, quick: bool = False) -> dict:
    """Ферма удержаний (отказ в инвентаре) в трёх режимах; люди в фоне видят, сколько их удержаний отклонено."""
    kind = "hold_farm"
    cfg0 = base.with_(scale=0.15 if quick else 0.3, include=BG + (kind,))
    out = {"label": "SIMULATION: hold farm (denial of inventory): sessions/accounts hold seats and never pay, retry after 10 min timer",
           "variants": {}}
    for name, title, ov in HOLD_FARM_VARIANTS[:1] if quick else HOLD_FARM_VARIANTS:
        if quick:
            ov = dict(ov, n_sessions=30)
        cfg = cfg0.with_(farm=replace(base.farm, **ov))
        reqs = build_traffic(cfg, cat)
        shield, sh = _shield_recs(cfg, reqs, cat, want_engine=True)
        base_recs = [make_rec(r, baseline_outcome(r)) for r in reqs]
        lim = IPLimiter(cfg.ip_limit_pm)
        lim_recs = [make_rec(r, lim.handle(r)) for r in reqs]
        row = {"title": title, "params": dict(cfg.farm.__dict__), "modes": {}}
        for mode, recs in (("baseline", base_recs), ("iplimit", lim_recs), ("shield", shield)):
            m = compute_metrics(recs, cat.n, cat.changes, **metric_kwargs(cat))
            xs = [x for x in recs if x.kind == kind]
            keys = ("holds_bot_attempts", "holds_bot_granted", "locked_seat_hours_bot", "bot_locked_share_of_catalog_seat_hours",
                    "bot_events_hit", "bot_peak_locked_share_max", "bot_peak_locked_share_mean", "holds_human_attempts",
                    "holds_human_denied_share", "holds_human_denied_reasons", "human_hold_login_prompt_share", "holds_bot_denied_reasons")
            row["modes"][mode] = {k: m[k] for k in keys}
            row["modes"][mode]["farm_classified_bot_share"] = (sum(1 for x in xs if x.cls in ("suspected_bot", "confirmed_bot")) / len(xs)) if xs else None
            row["modes"][mode]["farm_max_risk"] = max((x.risk for x in xs), default=0.0)
        row["engine_counters"] = {k: v for k, v in sorted(sh.stats.items()) if not k.startswith("sig_")}
        row["anon_hold_cap_share"] = cfg.thresholds.hold_anon_seat_share
        out["variants"][name] = row
    return out


def d0_side_channel(cat: Catalog, periods=(60.0, 300.0, 900.0)) -> dict:
    """Какую свежесть даёт публичный D0 («цена от», статус) сам по себе, если опрашивать его без перерыва.
    Расчёт по изменениям каталога симуляции: без защиты изменение видно сразу; с защитой D0 пересчитывается тем же
    тактом 15 мин, что и D1-A (фаза такта у события своя), «распродано» сразу. Это расчёт, не прогон движка."""
    th = Thresholds()
    ch = cat.d0_changes()
    top = set(cat.popular[:150])
    res = {"label": "CALCULATION on the simulated catalog: ideal D0 poller, poll phase per event", "tick_s": th.d1a_period,
           "d0_visible_changes": len(ch), "immediate_sold_out": sum(1 for c in ch if c[2]), "periods": {}}
    for P in periods:
        row = {}
        for label, ev in (("all", None), ("top150", top)):
            lb, ls = [], []
            for tc, e, imm in ch:
                if ev is not None and e not in ev:
                    continue
                off = ((e * 37) % 1000) / 1000.0 * P
                nxt = lambda x: off + ceil((x - off) / P) * P
                lb.append(nxt(tc) - tc)
                if imm:
                    ls.append(nxt(tc) - tc)
                else:
                    phase = ((e * 7919 + 13) % 997) / 997.0 * th.d1a_period
                    s = phase + ceil((tc - phase) / th.d1a_period) * th.d1a_period
                    ls.append(nxt(s) - tc)
            row[label] = {"changes": len(lb), "baseline_median_s": median(lb) if lb else None,
                          "shield_median_s": median(ls) if ls else None}
        res["periods"][str(int(P))] = row
    return res


def ip_limit_sweep(cat: Catalog, reqs, limits=(20, 30, 60, 120, 240, 600)) -> dict:
    out = {}
    for L in limits:
        lim = IPLimiter(L)
        recs = [make_rec(r, lim.handle(r)) for r in reqs]
        m = compute_metrics(recs, cat.n, cat.changes, **metric_kwargs(cat))
        out[str(L)] = {k: m[k] for k in ("human_block_rate", "catalog_coverage_bot", "catalog_coverage_bot_precise",
                                         "catalog_coverage_bot_exact", "scrape_share_served", "seo_ok", "partner_ok", "freshness_lag_bot")}
    return out
