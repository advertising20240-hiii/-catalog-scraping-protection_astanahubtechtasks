"""Тиры данных D1-A/D1-F, квоты D1, токен D2, повышенный спрос, T3, скидки доверия, поисковики, partner_legacy."""
import pytest

from helpers import googlebot, hreq, human_warmup
from shieldsim.agents import build_traffic
from shieldsim.catalog import Catalog
from shieldsim.config import SimConfig, StealthParams, Thresholds, Weights
from shieldsim.costmodel import COST_CONFIG, build_cost_model
from shieldsim.engine import Decision, Knowledge, Shield, snapshot_time
from shieldsim.metrics import freshness_lag, make_rec
from shieldsim.model import Outcome, Request
from shieldsim.sim import make_knowledge
from shieldsim.engine import baseline_outcome

CAT = Catalog(1, 2000)
BOT = ("suspected_bot", "confirmed_bot")


# ---------------------------------------------------------------- D1-A
def test_d1a_snapshot_is_old_and_not_aligned_to_changes():
    th = Thresholds()
    ages = []
    for e in range(200):
        t = 5000.0 + e * 13.7
        dt = snapshot_time(e, t, th.d1a_period)
        assert dt <= t and t - dt < th.d1a_period
        ages.append(t - dt)
    assert 300 < sum(ages) / len(ages) < 600                       # в среднем около 7.5 мин, а не 0
    # фазы разных событий разные (нет общей границы), и ни одна не равна моментам изменений каталога
    assert len({round(snapshot_time(e, 10_000.0, th.d1a_period), 3) for e in range(200)}) > 150


def test_anonymous_js_session_gets_d1a_with_lag_in_shield_vs_fresh_in_baseline():
    sh = Shield()
    t, _ = human_warmup(sh, "anon1", 0.0, 3)
    o = sh.handle(hreq(t + 20, "prices", 11, "anon1"))
    assert o.tier == "D1A" and 0 <= (t + 20) - o.data_t < 900
    b = baseline_outcome(hreq(t + 20, "prices", 11, "anon1"))
    assert b.data_t == t + 20


def test_undetected_stealth_monitor_sees_prices_late_in_shield_but_not_in_baseline():
    sp = StealthParams(variant="anonymous", n_sessions=8, events_subset=240, period_s=1800.0)
    cfg = SimConfig(scale=0.2, include=("human_desktop", "human_mobile_cgnat", "stealth_monitor"), stealth=sp)
    reqs = build_traffic(cfg, CAT)
    sh = Shield(cfg.thresholds, cfg.weights, True, cfg.seed, make_knowledge(cfg, CAT))
    recs = [make_rec(r, sh.handle(r)) for r in reqs]
    base = [make_rec(r, baseline_outcome(r)) for r in reqs]
    mon = [x for x in recs if x.kind == "stealth_monitor"]
    assert mon
    assert sum(x.cls in BOT for x in mon) / len(mon) < 0.05           # не обнаружен классификацией
    assert max(x.risk for x in mon) < 60
    exact = [x for x in mon if x.status == 200 and x.tier in ("D1A", "D1F", "D2", "D2s")]
    assert exact and {x.tier for x in exact} == {"D1A"}              # анонимно: только срез D1-A

    def lag(rs):
        f = {}
        for x in rs:
            if x.kind == "stealth_monitor" and x.status == 200 and x.tier in ("D1A", "FULL") and x.event is not None:
                f.setdefault(x.event, []).append((x.t, x.t if x.data_t is None else x.data_t))
        return freshness_lag(f, CAT.changes)
    assert lag(recs) > lag(base) + 120                                 # срез старше минимум на минуты (в среднем +7.5 мин)
    assert not any(x.cls in BOT for x in recs if x.group == "human")


# ---------------------------------------------------------------- D1-F
def test_d1f_for_verified_account_and_for_purchase_flow_only():
    sh = Shield()
    t, _ = human_warmup(sh, "acc", 0.0, 3)
    o = sh.handle(hreq(t + 20, "prices", 3, "acc", account="u1", verified_phone=True))
    assert o.tier == "D1F" and 0 <= (t + 20) - o.data_t < 90
    t2, _ = human_warmup(sh, "acc2", 0.0, 3)
    assert sh.handle(hreq(t2 + 20, "prices", 3, "acc2", account="u2", verified_phone=False)).tier == "D1A"
    t3, _ = human_warmup(sh, "flow", 0.0, 3)
    sh.handle(hreq(t3 + 5, "seatmap", 9, "flow", token="own", purchase=True))      # «начало покупки» без удержания ничего не открывает
    assert sh.handle(hreq(t3 + 5.5, "prices", 9, "flow")).tier == "D1A"
    assert sh.handle(hreq(t3 + 6, "hold", 9, "flow")).hold == "granted"             # сценарий покупки = активное удержание
    assert sh.handle(hreq(t3 + 7, "prices", 9, "flow")).tier == "D1F"
    assert sh.handle(hreq(t3 + 8, "prices", 10, "flow")).tier == "D1A"             # другое событие: вне сценария покупки
    assert sh.handle(hreq(t3 + 700, "prices", 9, "flow")).tier == "D1A"            # удержание истекло


# ---------------------------------------------------------------- квоты D1
def test_d1_anonymous_quota_30_events_per_day_then_d0_and_login_offer():
    sh = Shield()
    t, _ = human_warmup(sh, "q", 0.0, 6)      # 6 событий из квоты
    tiers = []
    for i in range(30):
        tiers.append(sh.handle(hreq(t + 5 + i, "prices", 100 + i, "q")))
    assert [o.tier for o in tiers[:24]] == ["D1A"] * 24             # 6 + 24 = 30 событий
    assert all(o.tier == "D0" and o.login_offer and o.status == 200 for o in tiers[24:])


def test_d1_anonymous_refresh_limit_4_per_hour_per_event():
    sh = Shield()
    t, _ = human_warmup(sh, "r", 0.0, 3)
    out = [sh.handle(hreq(t + 10 + 300 * i, "prices", 77, "r")) for i in range(6)]   # каждые 5 мин
    assert [o.tier for o in out] == ["D1A"] * 4 + ["D0"] * 2
    assert sh.handle(hreq(t + 10 + 3700, "prices", 77, "r")).tier == "D1A"           # час прошёл


def test_d1_account_quota_150():
    sh = Shield()
    t, _ = human_warmup(sh, "ac", 0.0, 3)
    tiers = [sh.handle(hreq(t + 5 + i * 0.5, "prices", 300 + i, "ac", account="u9", verified_phone=True)) for i in range(160)]
    assert sum(o.tier == "D1F" for o in tiers) == 150
    assert all(o.tier == "D1A" for o in tiers[-10:])                 # сверх 150 событий в сутки: D1-A, не D1-F
    assert sh.stats["d1f_cap_to_d1a"] == 10


def test_d1f_account_refresh_cap_12_per_hour_then_d1a():
    sh = Shield()
    t, _ = human_warmup(sh, "ar", 0.0, 3)
    out = [sh.handle(hreq(t + 10 + 200 * i, "prices", 55, "ar", account="u7", verified_phone=True)) for i in range(15)]   # 15 за 47 мин
    assert [o.tier for o in out[:12]] == ["D1F"] * 12
    assert all(o.tier in ("D1A", "D0") for o in out[12:])


# ---------------------------------------------------------------- токен D2
def _seat(sh, t, sid, ev, **kw):
    return sh.handle(hreq(t, "seatmap", ev, sid, token="own", **kw))


def _hold(sh, t, sid, ev, **kw):
    return sh.handle(hreq(t, "hold", ev, sid, **kw))


def test_d2_token_extends_by_actions_and_does_not_consume_quota_repeatedly():
    sh = Shield()
    t, _ = human_warmup(sh, "tk", 0.0, 3)
    o = [_seat(sh, t + 10 + 100 * i, "tk", 5) for i in range(12)]      # 12 действий за 1100 с, одно событие
    assert all(x.tier == "D2s" for x in o)
    Q = sh._quota(hreq(t, "seatmap", 5, "tk"))
    assert len(Q.seat_d) == 2                                                      # токен 15 мин максимум -> 2 выдачи на 1100 с
    # 3 повторных запроса внутри токена квоту не тратят
    sh2 = Shield()
    t2, _ = human_warmup(sh2, "tk2", 0.0, 3)
    [_seat(sh2, t2 + 10 + 20 * i, "tk2", 6) for i in range(5)]
    assert len(sh2._quota(hreq(t2, "seatmap", 6, "tk2")).seat_d) == 1


def test_d2_anonymous_quota_10_per_hour_30_per_day_then_offer_to_login_no_hard_refusal():
    sh = Shield()
    t, _ = human_warmup(sh, "dq", 0.0, 3)
    outs = [_seat(sh, t + 10 + i, "dq", 200 + i) for i in range(14)]
    assert sum(o.tier == "D2s" for o in outs) == 10
    rest = outs[10:]
    assert all(o.status == 200 and o.login_offer and o.tier in ("D1A", "D0") for o in rest)   # жёсткого отказа нет
    # час спустя квота на час восстановлена, но не суточная: всего 30
    tot = 10
    for h in range(1, 6):
        for i in range(10):
            o = _seat(sh, t + 3700 * h + i, "dq", 400 + h * 10 + i)
            tot += o.tier == "D2s"
    assert tot == 30


def test_d2_account_quota_30_per_hour_100_per_day():
    sh = Shield()
    got = 0
    for s in range(6):
        sid = f"ac{s}"
        t, _ = human_warmup(sh, sid, s * 4000.0, 3)
        for i in range(40):
            o = _seat(sh, t + 5 + i, sid, 1 + i, account="A1", verified_phone=True)
            got += o.tier == "D2"
            if s == 0 and i == 39:
                assert got == 30                                                       # 30 в час
    assert got == 100


def test_d2_reissue_not_more_often_than_once_per_60s():
    th = Thresholds(d2_token_ttl=30.0)
    sh = Shield(th)
    t, _ = human_warmup(sh, "ri", 0.0, 3)
    a = _seat(sh, t + 10, "ri", 8)
    b = _seat(sh, t + 50, "ri", 8)          # токен истёк (30 с), с выдачи 40 с < 60 с
    c = _seat(sh, t + 75, "ri", 8)          # с выдачи 65 с >= 60 с
    assert a.tier == "D2s" and b.tier != "D2s" and c.tier == "D2s"


def test_d2_realtime_only_with_hold_or_verified_phone_account_else_snapshot_60s():
    sh = Shield()
    t, _ = human_warmup(sh, "ob", 0.0, 3)
    outs = [_seat(sh, t + 10 + 240 * i, "ob", 12) for i in range(10)]            # анонимно, без удержания
    assert all(o.tier == "D2s" and o.data_t % 60.0 == pytest.approx(0.0, abs=1e-6) for o in outs)     # срез 60 с, не реальное время
    # «начало покупки» без удержания реального времени не даёт
    assert _seat(sh, t + 3000, "ob", 13, purchase=True).tier == "D2s"
    # с активным удержанием: реальное время
    t2, _ = human_warmup(sh, "ob2", 0.0, 3)
    assert _hold(sh, t2 + 5, "ob2", 12).hold == "granted"
    outs2 = [_seat(sh, t2 + 10 + 40 * i, "ob2", 12) for i in range(10)]
    assert all(o.tier == "D2" and o.data_t == t2 + 10 + 40 * i for i, o in enumerate(outs2))
    # по другому событию удержания нет: срез
    assert _seat(sh, t2 + 100, "ob2", 14).tier == "D2s"
    # аккаунт с телефоном: пакеты 12 с без удержания, после бюджета 90 мин срез
    t3, _ = human_warmup(sh, "ob3", 0.0, 3)
    outs3 = [_seat(sh, t3 + 10 + 240 * i, "ob3", 15, account="vp", verified_phone=True) for i in range(30)]
    d2 = [o for o in outs3 if o.tier == "D2"]
    sl = [o for o in outs3 if o.tier == "D2s"]
    assert d2 and sl and outs3.index(sl[0]) > outs3.index(d2[-1]) - 1
    assert all(o.data_t % 12.0 == pytest.approx(0.0, abs=1e-6) or o.data_t % 12.0 == pytest.approx(12.0) for o in d2)


def test_high_demand_anonymous_sees_snapshot_without_login_wall_hold_needs_verified_phone():
    sh = Shield(know=Knowledge(high_demand=frozenset({7})))
    t, _ = human_warmup(sh, "hd1", 0.0, 3)
    anon = _seat(sh, t + 5, "hd1", 7)
    assert anon.tier == "D2s" and not anon.login_offer and anon.status == 200       # просмотр без входа
    best = sh.handle(hreq(t + 6, "best", 7, "hd1"))
    assert best.tier == "BEST" and best.status == 200                                 # «лучшие доступные» работают
    h = _hold(sh, t + 7, "hd1", 7)
    assert h.hold == "denied_account_required" and h.login_offer                      # удержание только аккаунту с телефоном
    t, _ = human_warmup(sh, "hd2", 0.0, 3)
    assert _hold(sh, t + 5, "hd2", 7, account="n1", verified_phone=False).hold == "denied_account_required"
    t, _ = human_warmup(sh, "hd3", 0.0, 3)
    assert _hold(sh, t + 5, "hd3", 7, account="n2", verified_phone=True).hold == "granted"
    assert _seat(sh, t + 6, "hd3", 7, account="n2", verified_phone=True).tier == "D2"
    t, _ = human_warmup(sh, "hd4", 0.0, 3)
    assert _hold(sh, t + 5, "hd4", 8).hold == "granted"                               # обычное событие: анонимно можно


# ---------------------------------------------------------------- T3
def test_t3_split_invisible_75_79_captcha_80_84_or_failed_invisible():
    def serve(risk, **kw):
        sh = Shield()
        r = hreq(100.0, "event", 5, "t3", solve_p=0.0, **kw)
        S, C, I = sh._update(r, r.t)
        d = Decision("suspected_bot", risk, "T3", reasons=("x",), exp=1e9)
        o = Outcome(200, "none", d.cls, d.risk, d.level)
        return sh._serve(r, S, C, d, o, ("s", "t3"))
    o77 = serve(77.0)
    assert o77.challenged and not o77.captcha and o77.status == 200
    o82 = serve(82.0)
    assert o82.challenged and o82.captcha and o82.status == 403                        # solve_p=0: капча не решена
    o77f = serve(77.0, headless_art=True)                                              # провал невидимой -> капча
    assert o77f.captcha
    assert Thresholds().t3_min == 75.0 and Thresholds().captcha_min == 80.0


# ---------------------------------------------------------------- скидки доверия
def _score(sh, r, t):
    S, C, I = sh._update(r, t)
    return sh.score(r, S, C, I, t)


def test_trust_discount_only_reduces_browser_network_and_is_capped_at_25():
    # 1) нет очков Браузер/Сеть: скидка = 0, очки объёма не уменьшаются
    def vol_risk(w):
        sh = Shield(w=w)
        last = None
        for i in range(70):                        # 70 стр/мин > 60: очки скорости
            last = _score(sh, hreq(i * 0.8, "event", 1 + i, "v"), i * 0.8)
        return last[0]
    base = vol_risk(Weights(credit_inputs=0, credit_statics=0, credit_purchase=0, credit_t3=0))
    with_credits = vol_risk(Weights())
    assert base > 0 and with_credits == base
    # 2) есть очки Сеть+Браузер = 30 (хостинг 20 + ch 10); кредиты 30 -> скидка не больше 25
    def net_risk(w):
        sh = Shield(w=w)
        last = None
        for i in range(5):
            last = _score(sh, hreq(i * 30.0, "event", 1 + i, "n", asn="AS-HOST-1", ch_mismatch=True), i * 30.0)
            sh.sess["n"].purchase = True                # оплата в сессии: кредит G2
        return last[0]
    no_cr = net_risk(Weights(credit_inputs=0, credit_statics=0, credit_purchase=0, credit_t3=0))
    cr = net_risk(Weights())
    assert no_cr - cr == pytest.approx(25.0)


# ---------------------------------------------------------------- поисковики
def _fetcher(domain, t=1.0, path="event", rdns_ok=True, ip_listed=False, claim="googlebot"):
    return Request(t=t, agent="gf", kind="gf", group="declared", ip="gu-1", asn="AS-SEARCH-G",
                   ua="Mozilla/5.0 (compatible; Googlebot/2.1)", ja4="googlebot", h2="h2_bot", hdr="hdr_bot", path=path, event=3,
                   claim=claim, rdns_ok=rdns_ok, rdns_domain=domain, ip_listed=ip_listed, referer_catalog=False)


def test_googlebot_trusted_only_googlebot_com_google_com_or_ip_list():
    sh = Shield()
    assert sh.handle(_fetcher("googlebot.com")).cls == "verified_search"
    assert sh.handle(_fetcher("google.com")).cls == "verified_search"
    assert sh.handle(_fetcher(None, rdns_ok=False, ip_listed=True)).cls == "verified_search"


def test_googleusercontent_not_trusted_d0_only_not_fake():
    sh = Shield()
    o = sh.handle(_fetcher("googleusercontent.com"))
    assert o.cls == "declared_bot_other" and o.tier == "D0" and o.status == 200 and o.cls != "verified_search"
    assert sh.handle(_fetcher("googleusercontent.com", path="prices")).status == 403      # D1 им не отдаём
    assert sh.handle(_fetcher("googleusercontent.com", t=2.0)).cls != "confirmed_bot"     # не жёсткий признак подделки


def test_overload_google_503_yandex_429_never_403():
    sh = Shield()
    sh.overload = True
    g = sh.handle(_fetcher("googlebot.com"))
    y = sh.handle(_fetcher("yandex.ru", claim="yandexbot"))
    assert g.status == 503 and y.status == 429 and 403 not in (g.status, y.status)


# ---------------------------------------------------------------- partner_legacy
def _legacy(t, k=1, registered=True, ip="lg-1"):
    return Request(t=t, agent="lg", kind="partner_legacy", group="partner", ip=ip, asn="AS-PARTNER-5", ua="LegacyWidget/0.9",
                   ja4="python_requests", h2="h2_py", hdr="hdr_pyreq", sig="legacy", partner="legacy1" if registered else "x",
                   path="event", event=k, referer_catalog=False, opaque_ok=False)


def test_partner_legacy_never_t2_t4_even_with_bot_like_fingerprint_and_burst():
    sh = Shield(know=Knowledge(legacy={"legacy1": 2000}))
    outs = [sh.handle(_legacy(i * 0.1, k=i)) for i in range(1500)]                  # 10 стр/с, библиотечный TLS, числовые ID
    assert all(o.cls == "partner_legacy" and o.level in ("T0", "T1") and o.status == 200 and o.tier == "D0" for o in outs)
    assert not any(o.challenged or o.captcha or o.delay > 0 for o in outs)


def test_partner_legacy_daily_quota_and_registry_required():
    sh = Shield(know=Knowledge(legacy={"legacy1": 50}))
    outs = [sh.handle(_legacy(i)) for i in range(60)]
    assert [o.status for o in outs[:50]] == [200] * 50 and outs[50].status == 429 and outs[50].level == "T1"
    assert sh.handle(_legacy(86400.0 + 5)).status == 200                              # новые сутки
    o = sh.handle(_legacy(7.0, registered=False, ip="lg-2"))
    assert o.cls != "partner_legacy"                                                 # вне реестра: обычный путь


# ---------------------------------------------------------------- NV6, NV7, RP2, монитор по событиям
def test_nv6_uniform_interest_flags_unpopular_heavy_session_not_popular_one():
    know = Knowledge(unpopular=frozenset(range(1000, 2000)))
    sh = Shield(know=know)
    uni = pop = None
    for i in range(20):
        uni = _score(sh, hreq(i * 40.0, "prices", 1000 + i, "uni"), i * 40.0)
        pop = _score(sh, hreq(i * 40.0, "prices", i, "pop"), i * 40.0)
    assert "uniform_interest" in uni[1] and "uniform_interest" not in pop[1]


def test_nv7_seat_minutes_without_hold_or_purchase_flagged():
    sh = Shield()
    t, _ = human_warmup(sh, "nv7", 0.0, 3)
    for i in range(30):                                                              # 30 сеансов подряд без удержания
        sh.handle(hreq(t + 10 + 600 * i, "seatmap", 20 + i, "nv7", token="own"))
        sh.handle(hreq(t + 10 + 600 * i + 200, "seatmap", 20 + i, "nv7", token="own"))
    r = hreq(t + 20000, "event", 99, "nv7")
    _, reasons = _score(sh, r, r.t)
    assert "seat_minutes_per_purchase" in reasons


def test_rp2_sync_with_price_changes_flagged():
    ch = {e: [1000.0 * (k + 1) for k in range(10)] for e in range(5)}
    sh = Shield(know=Knowledge(changes=ch))
    last = None
    for k in range(10):
        e = k % 5
        last = _score(sh, hreq(1000.0 * (k + 1) + 30, "prices", e, "sy"), 1000.0 * (k + 1) + 30)
    assert "sync_with_changes" in last[1]


def test_event_monitor_flags_repeated_polling_with_no_purchase_starts():
    sh = Shield()
    for sid in ("m1", "m2"):
        t, _ = human_warmup(sh, sid, 0.0, 2)
        for k in range(10):
            sh.handle(hreq(t + 10 + 700 * k, "prices", 1500, sid))
    for i in range(10):
        sh.handle(hreq(5.0 + i, "prices", 1600, f"h{i}"))
    fl = sh.event_monitor()["flagged"]
    assert 1500 in fl and 1600 not in fl


# ---------------------------------------------------------------- модель стоимости
def test_cost_model_shield_costs_more_and_labels_assumptions():
    cm = build_cost_model(Thresholds())
    ref = cm["config"]["pricing_usd"]["reference"]
    assert "ASSUMPTIONS" in cm["config"]["label"] and "2captcha" in ref.lower() and "оценки автора" in ref
    for sc in cm["scenarios"].values():
        b, s = sc["regimes"]["baseline"], sc["regimes"]["shield"]
        assert s["usd_per_day"] > 5 * b["usd_per_day"]
        assert s["seat_lag_median_s"] > b["seat_lag_median_s"]
        assert s["price_lag_median_s"] >= b["price_lag_median_s"]
    an = cm["scenarios"]["stealth_anonymous"]["regimes"]["shield"]
    assert an["sessions_min_by_d1_quota"] == 44 and cm["scenarios"]["stealth_accounts"]["regimes"]["shield"]["accounts_needed"] == 9
    assert COST_CONFIG["pricing_usd"]["residential_proxy_per_gb"] > 0
