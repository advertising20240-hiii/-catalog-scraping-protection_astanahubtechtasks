"""Метрики проектного документа (раздел 9; имена не менять) по журналу (запрос, исход).

Истинные метки клиентов (group) известны только симулятору; классификация (cls) — решение движка.
Правило: метрики про ботов (coverage, leaked, freshness) считаем по ИСТИННЫМ ботам (group == "bot"),
scrape_share и human_fpr — по КЛАССИФИКАЦИИ; рядом всегда истинная доля и доля обнаружения.
records_leaked = события, по которым боты (или классифицированные как боты) получили СВЕЖИЕ данные (D1-F, D2 в реальном
времени); records_snapshot = события, отданные ботам только срезом (D1-A, D2s).
"""
from __future__ import annotations

from bisect import bisect_left
from dataclasses import dataclass
from statistics import median
from typing import Iterable, Optional

from .model import CATALOG_PATHS, DATA_TIERS, DAY, EXACT_TIERS, PRECISE_TIERS, SNAPSHOT_TIERS

BOT_CLASSES = ("suspected_bot", "confirmed_bot")


@dataclass(slots=True)
class Rec:
    kind: str = "x"
    agent: str = "x"
    group: str = "human"            # human|search|partner|declared|bot
    t: float = 0.0
    path: str = "event"
    event: Optional[int] = None
    status: int = 200
    tier: str = "D0"
    cls: str = "human"
    level: str = "T0"
    challenged: bool = False
    captcha: bool = False
    limited: bool = False
    cached: bool = False
    over_quota: bool = False
    delay: float = 0.0
    risk: float = 0.0
    data_t: Optional[float] = None   # на какой момент актуальны отданные данные (None = на момент запроса)
    purchase: bool = False           # завершённая оплата (для human_fpr по покупателям)
    login_offer: bool = False
    hold: str = ""                   # исход запроса удержания: granted | denied_<причина>
    seats: int = 0
    locked_s: float = 0.0


def make_rec(r, o, cls=None) -> Rec:
    return Rec(r.kind, r.agent, r.group, r.t, r.path, r.event, o.status, o.tier, cls or o.cls, o.level,
               o.challenged, o.captcha, o.limited, o.cached, r.over_quota, o.delay, o.risk, o.data_t,
               r.path == "pay" and o.status == 200, o.login_offer, o.hold, o.seats, o.locked_s)


def _div(a, b):
    return (a / b) if b else None


def freshness_lag(bot_fetches: dict, changes: list, t_end: float = DAY) -> Optional[float]:
    """Медиана задержки между изменением цены/остатка и первым получением ботом данных, в которых оно уже видно.
    bot_fetches: событие -> список t (данные актуальны на момент запроса) или (t, data_t) (срез D1-A/D1-F, пакет D2).
    Видно изменение tc, если data_t >= tc; задержка = t запроса - tc. Только события, которые бот хоть раз получил;
    без последующего получения — цензура t_end."""
    lags = freshness_lags(bot_fetches, changes, t_end)
    return median(lags) if lags else None


def freshness_lags(bot_fetches: dict, changes: list, t_end: float = DAY) -> list:
    prep: dict = {}
    for e, xs in bot_fetches.items():
        pairs = sorted((x if isinstance(x, tuple) else (x, x)) for x in xs)
        ts = [p[0] for p in pairs]
        dm, mx = [], float("-inf")
        for _, dt in pairs:
            mx = max(mx, dt)
            dm.append(mx)                       # бегущий максимум data_t: монотонный
        prep[e] = (ts, dm)
    lags = []
    for tc, e in changes:
        pe = prep.get(e)
        if not pe:
            continue
        ts, dm = pe
        i = bisect_left(dm, tc)
        lags.append((ts[i] - tc) if i < len(ts) else (t_end - tc))
    return lags


def _fetches(recs, agents=None) -> dict:
    fetch: dict = {}
    for x in recs:
        if x.status == 200 and x.tier in EXACT_TIERS and x.event is not None and (agents is None or x.agent in agents):
            fetch.setdefault(x.event, []).append((x.t, x.t if x.data_t is None else x.data_t))
    return fetch


def _holds_metrics(recs, capacity) -> dict:
    """Удержания мест: отказ в инвентаре (сколько мест и на сколько заблокировали боты) и неудобство для людей."""
    out: dict = {}
    hs = [x for x in recs if x.path == "hold"]
    for who, sel in (("bot", lambda x: x.group == "bot"), ("human", lambda x: x.group == "human")):
        xs = [x for x in hs if sel(x)]
        g = [x for x in xs if x.hold == "granted"]
        out[f"holds_{who}_attempts"] = len(xs)
        out[f"holds_{who}_granted"] = len(g)
        out[f"holds_{who}_denied_share"] = _div(len(xs) - len(g), len(xs))
        out[f"locked_seat_hours_{who}"] = sum(x.seats * x.locked_s for x in g) / 3600.0
        reasons: dict = {}
        for x in xs:
            if x.hold != "granted":
                reasons[x.hold] = reasons.get(x.hold, 0) + 1
        out[f"holds_{who}_denied_reasons"] = reasons
    xs = [x for x in hs if x.group == "human"]
    out["human_hold_login_prompt_share"] = _div(sum(1 for x in xs if x.login_offer), len(xs))
    if capacity:
        total = sum(capacity.values()) * 24.0
        out["bot_locked_share_of_catalog_seat_hours"] = out["locked_seat_hours_bot"] / total if total else None
        per: dict = {}
        for x in hs:
            if x.group == "bot" and x.hold == "granted" and x.event is not None:
                per.setdefault(x.event, []).extend(((x.t, x.seats), (x.t + x.locked_s, -x.seats)))
        peaks = []
        for e, ev in per.items():
            ev.sort(key=lambda p: (p[0], p[1]))          # на одном t сначала освобождение
            cur = best = 0
            for _, d in ev:
                cur += d
                best = max(best, cur)
            peaks.append(best / capacity[e])
        out["bot_events_hit"] = len(peaks)
        out["bot_peak_locked_share_max"] = max(peaks) if peaks else None
        out["bot_peak_locked_share_mean"] = (sum(peaks) / len(peaks)) if peaks else None
    return out


def compute_metrics(recs: Iterable[Rec], n_events: int, changes: list, t_end: float = DAY, capacity: dict | None = None,
                    d0_changes: list | None = None) -> dict:
    recs = list(recs)
    cat = [x for x in recs if x.path in CATALOG_PATHS]
    n_cat = len(cat)
    m: dict = {"catalog_requests": n_cat, "total_requests": len(recs)}
    m["scrape_share"] = _div(sum(1 for x in cat if x.cls in BOT_CLASSES), n_cat)
    m["scrape_share_truth"] = _div(sum(1 for x in cat if x.group == "bot"), n_cat)
    m["scrape_detection_rate"] = _div(sum(1 for x in cat if x.group == "bot" and x.cls in BOT_CLASSES),
                                      sum(1 for x in cat if x.group == "bot"))
    served = [x for x in cat if x.status == 200]
    m["scrape_share_served"] = _div(sum(1 for x in served if x.group == "bot"), len(served))
    bots = [x for x in recs if x.group == "bot"]
    susp = [x for x in recs if x.group == "bot" or x.cls in BOT_CLASSES]      # фактически боты или классифицированы как боты
    ok = lambda x, tiers: x.status == 200 and x.tier in tiers and x.event is not None
    fresh = {x.event for x in susp if ok(x, PRECISE_TIERS)}
    snap = {x.event for x in susp if ok(x, SNAPSHOT_TIERS)} - fresh
    leaked = {x.event for x in bots if ok(x, DATA_TIERS)}
    precise = {x.event for x in bots if ok(x, PRECISE_TIERS)}
    exact = {x.event for x in bots if ok(x, EXACT_TIERS)}
    d0 = {x.event for x in bots if x.status == 200 and x.path == "event" and x.event is not None}
    d2 = {x.event for x in bots if x.status == 200 and x.tier in ("D2", "FULL") and x.path == "seatmap" and x.event is not None}
    m["records_leaked_d2"] = len(d2)
    m["records_leaked"] = len(fresh)                  # свежие данные (D1-F, D2 в реальном времени)
    m["records_snapshot"] = len(snap)                 # только срезы D1-A / D2s
    m["records_leaked_any"] = len(leaked)             # любые данные D1/D2 (включая неточный тир D1c)
    m["records_leaked_precise"] = len(precise)
    m["records_leaked_exact"] = len(exact)
    m["catalog_coverage_bot"] = _div(len(leaked), n_events)
    m["catalog_coverage_bot_precise"] = _div(len(precise), n_events)     # свежие данные: D1-F, D2 в реальном времени, без защиты
    m["catalog_coverage_bot_exact"] = _div(len(exact), n_events)         # включая D1-A (срез 15 мин)
    m["catalog_coverage_bot_d0"] = _div(len(d0), n_events)
    # freshness_lag_bot только по ОБНАРУЖЕННЫМ ботам (тип клиента, у которого >= 50% запросов классифицированы как бот)
    ag: dict = {}
    for x in bots:
        c = ag.setdefault(x.agent, [0, 0])
        c[0] += 1
        c[1] += x.cls in BOT_CLASSES
    detected = {a for a, (n, k) in ag.items() if k / n >= 0.5}
    m["freshness_lag_bot"] = freshness_lag(_fetches(bots, detected), changes, t_end)   # секунды; None = данных нет
    m["freshness_lag_bot_all"] = freshness_lag(_fetches(bots), changes, t_end)
    m["bot_agents_detected"] = len(detected)
    m["bot_agents_total"] = len(ag)
    sm = [x for x in bots if x.kind == "stealth_monitor"]
    m["freshness_lag_stealth_monitor"] = freshness_lag(_fetches(sm), changes, t_end) if sm else None
    if d0_changes is not None:
        # свежесть только по публичному D0 («цена от», статус): тот же такт 15 мин, «распродано» сразу
        def d0_lag(xs):
            f1, f2 = {}, {}
            for x in xs:
                if x.status == 200 and x.path == "event" and x.event is not None and x.tier in ("D0", "FULL"):
                    f1.setdefault(x.event, []).append((x.t, x.t if x.data_t is None else x.data_t))
                    f2.setdefault(x.event, []).append((x.t, x.t))
            lags = freshness_lags(f1, [(tc, e) for tc, e, imm in d0_changes if not imm], t_end) + \
                freshness_lags(f2, [(tc, e) for tc, e, imm in d0_changes if imm], t_end)
            return median(lags) if lags else None
        m["freshness_lag_d0_bot"] = d0_lag(bots)
        m["freshness_lag_d0_stealth_monitor"] = d0_lag(sm) if sm else None
        m["d0_changes_total"] = len(d0_changes)
        m["d0_changes_immediate_sold_out"] = sum(1 for c in d0_changes if c[2])
    m.update(_holds_metrics(recs, capacity))
    # люди: по сессиям
    hs: dict = {}
    for x in recs:
        if x.group != "human":
            continue
        h = hs.setdefault(x.agent, [False, False, False, False, False, False])
        if x.purchase:
            h[5] = True
        if x.challenged:
            h[0] = True
        if x.level == "T4" and x.status in (403, 429):
            h[1] = True
        if x.cls in BOT_CLASSES:
            h[2] = True
        if x.status == 429:
            h[3] = True
        if x.captcha:
            h[4] = True
    nh = len(hs)
    m["human_sessions"] = nh
    m["human_challenge_rate"] = _div(sum(1 for h in hs.values() if h[0]), nh)
    m["human_block_rate"] = _div(sum(1 for h in hs.values() if h[1]), nh)
    m["human_fpr_all_sessions"] = _div(sum(1 for h in hs.values() if h[2]), nh)
    # человек = сессия, завершившая/начавшая покупку; human_fpr оценивается по покупателям
    pur = [h for h in hs.values() if h[5]]
    m["human_purchasers"] = len(pur)
    m["human_fpr"] = _div(sum(1 for h in pur if h[2]), len(pur))
    m["human_challenge_rate_purchasers"] = _div(sum(1 for h in pur if h[0]), len(pur))
    m["human_block_rate_purchasers"] = _div(sum(1 for h in pur if h[1]), len(pur))
    hseat = [x for x in recs if x.group == "human" and x.path == "seatmap"]
    m["human_seatmap_requests"] = len(hseat)
    m["human_seatmap_login_offer_share"] = _div(sum(1 for x in hseat if x.login_offer), len(hseat))   # запрос входа (цель ~0)
    m["human_seatmap_snapshot_share"] = _div(sum(1 for x in hseat if x.tier == "D2s"), len(hseat))   # срез 60 с
    m["human_seatmap_realtime_share"] = _div(sum(1 for x in hseat if x.tier in ("D2", "FULL")), len(hseat))
    m["human_seatmap_other_share"] = _div(sum(1 for x in hseat if x.tier not in ("D2", "D2s", "FULL")), len(hseat))
    m["human_limited_rate"] = _div(sum(1 for h in hs.values() if h[3]), nh)
    m["human_captcha_rate"] = _div(sum(1 for h in hs.values() if h[4]), nh)
    hreq = [x for x in recs if x.group == "human"]
    m["human_request_ok"] = _div(sum(1 for x in hreq if x.status == 200), len(hreq))
    se = [x for x in recs if x.group == "search"]
    # seo_ok: доля запросов проверенных поисковиков БЕЗ ответа, вызванного защитой или перегрузкой (403, 429, 5xx, страница
    # проверки, редирект в очередь); легитимные 301/404/410 сбоем не считаются
    m["seo_ok"] = _div(sum(1 for x in se if not (x.status in (403, 429) or x.status >= 500 or x.challenged)), len(se))
    m["seo_403_or_captcha"] = sum(1 for x in se if x.status == 403 or x.challenged)
    m["partner_legacy_t2_t4"] = sum(1 for x in recs if x.kind == "partner_legacy" and x.level in ("T2", "T3", "T4"))
    pa = [x for x in recs if x.group == "partner" and not x.over_quota]
    m["partner_ok"] = _div(sum(1 for x in pa if x.status == 200), len(pa))
    po = [x for x in recs if x.group == "partner" and x.over_quota]
    m["partner_over_quota_429_share"] = _div(sum(1 for x in po if x.status == 429), len(po))
    return m


def per_agent(recs: Iterable[Rec], n_events: int, changes: list = ()) -> dict:
    by: dict = {}
    for x in recs:
        by.setdefault(x.kind, []).append(x)
    out = {}
    for kind, xs in by.items():
        n = len(xs)
        ok = sum(1 for x in xs if x.status == 200)
        t0 = xs[0].t
        det = next((x.t for x in xs if x.cls in BOT_CLASSES), None)
        before = None if det is None else sum(1 for x in xs if x.t < det)
        prec = {x.event for x in xs if x.status == 200 and x.tier in PRECISE_TIERS and x.event is not None}
        exact = {x.event for x in xs if x.status == 200 and x.tier in EXACT_TIERS and x.event is not None}
        anyd = {x.event for x in xs if x.status == 200 and x.tier in DATA_TIERS and x.event is not None}
        cls_c: dict = {}
        for x in xs:
            cls_c[x.cls] = cls_c.get(x.cls, 0) + 1
        out[kind] = {
            "group": xs[0].group, "requests": n, "ok_200": _div(ok, n),
            "blocked_T4": _div(sum(1 for x in xs if x.level == "T4" and x.status in (403, 429)), n),
            "challenged_T3": _div(sum(1 for x in xs if x.challenged), n),
            "limited_429": _div(sum(1 for x in xs if x.status == 429), n),
            "not_found_404": _div(sum(1 for x in xs if x.status == 404), n),
            "classified_bot_share": _div(sum(1 for x in xs if x.cls in BOT_CLASSES), n),
            "events_precise": len(prec), "events_exact": len(exact), "events_any_data": len(anyd),
            "coverage_exact": _div(len(exact), n_events),
            "freshness_lag_s": freshness_lag(_fetches(xs), changes) if changes else None,
            "coverage_precise": _div(len(prec), n_events),
            "requests_before_detection": before,
            "detection_after_s": None if det is None else det - t0,
            "classes": cls_c,
            "holds_attempts": sum(1 for x in xs if x.path == "hold"),
            "holds_granted": sum(1 for x in xs if x.hold == "granted"),
            "locked_seat_hours": sum(x.seats * x.locked_s for x in xs if x.hold == "granted") / 3600.0,
            "payments": sum(1 for x in xs if x.purchase),
        }
    return out
