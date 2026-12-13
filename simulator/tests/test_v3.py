"""Удержания мест как сценарий покупки, повышенный спрос без стены входа, привязка токена не к JA4, редкий отпечаток как ключ
наказания, лимиты D1-F аккаунта, побочный канал D0, ферма удержаний, новые сценарии модели стоимости."""
import pytest

from helpers import hreq, human_warmup
from shieldsim.agents import build_traffic
from shieldsim.catalog import Catalog
from shieldsim.config import FarmParams, SimConfig, Thresholds
from shieldsim.costmodel import build_cost_model
from shieldsim.engine import Knowledge, Shield, baseline_outcome
from shieldsim.experiments import d0_side_channel, hold_farm_experiment
from shieldsim.metrics import make_rec, per_agent
from shieldsim.sim import make_knowledge

CAT = Catalog(1, 2000)
BOT = ("suspected_bot", "confirmed_bot")


def hold(sh, t, sid, ev, **kw):
    return sh.handle(hreq(t, "hold", ev, sid, **kw))


def _score(sh, r, t):
    S, C, I = sh._update(r, t)
    return sh.score(r, S, C, I, t)


# ---------------------------------------------------------------- удержания: лимиты
def test_anonymous_hold_limits_1_active_3_per_day():
    sh = Shield()
    t, _ = human_warmup(sh, "a1", 0.0, 3)
    assert hold(sh, t + 1, "a1", 10).hold == "granted"
    assert hold(sh, t + 20, "a1", 11).hold == "denied_active_limit"            # одно активное
    assert hold(sh, t + 700, "a1", 11).hold == "granted"                       # первое истекло
    assert hold(sh, t + 1400, "a1", 12).hold == "granted"                      # третье за сутки
    o = hold(sh, t + 2100, "a1", 13)
    assert o.hold == "denied_day_limit" and o.status == 200
    assert hold(sh, t + 86400 + 3000, "a1", 13).hold == "granted"              # новые сутки


def test_account_hold_limits_2_active_10_per_day():
    sh = Shield()
    t, _ = human_warmup(sh, "ac", 0.0, 3)
    kw = dict(account="acc9", verified_phone=True)
    assert hold(sh, t + 1, "ac", 20, **kw).hold == "granted"
    assert hold(sh, t + 2, "ac", 21, **kw).hold == "granted"
    assert hold(sh, t + 3, "ac", 22, **kw).hold == "denied_active_limit"
    granted = 2
    for k in range(1, 12):                                                    # по 2 новых удержания каждые 10+ мин
        for j in range(2):
            granted += hold(sh, t + 700 * k + j, "ac", 30 + 2 * k + j, **kw).hold == "granted"
    assert granted == 10


def test_expired_unpaid_holds_two_in_a_row_add_20_and_payment_resets():
    sh = Shield()
    t, _ = human_warmup(sh, "ex", 0.0, 3)
    kw = dict(account="exa", verified_phone=True)
    r0 = hreq(t + 1500, "event", 70, "ex", **kw)
    risk0 = _score(sh, r0, r0.t)[0]
    hold(sh, t + 1, "ex", 40, **kw)
    hold(sh, t + 700, "ex", 41, **kw)                                         # первое истекло без оплаты
    hold(sh, t + 1400, "ex", 42, **kw)                                        # второе истекло
    r = hreq(t + 1500, "event", 71, "ex", **kw)
    risk, reasons = _score(sh, r, r.t)
    assert "expired_holds_streak" in reasons and risk - risk0 >= 19.9
    # оплата сбрасывает серию
    assert sh.handle(hreq(t + 1600, "pay", 42, "ex", **kw)).hold == "paid"
    r2 = hreq(t + 1700, "event", 72, "ex", **kw)
    assert "expired_holds_streak" not in _score(sh, r2, r2.t)[1]
    assert sh.handle(hreq(t + 1800, "pay", 99, "ex", **kw)).hold == "no_hold"    # оплата без удержания эффекта не даёт


def test_event_monitor_denominator_is_completed_payments_not_holds():
    sh = Shield()
    for sid in ("m1", "m2"):
        t, _ = human_warmup(sh, sid, 0.0, 2)
        for k in range(10):
            sh.handle(hreq(t + 10 + 700 * k, "prices", 1500, sid))
        hold(sh, t + 20, sid, 1500)                                           # попытка удержать места не считается покупкой
    assert 1500 in sh.event_monitor()["flagged"]
    sh2 = Shield()
    for sid in ("q1", "q2"):
        t, _ = human_warmup(sh2, sid, 0.0, 2)
        for k in range(10):
            sh2.handle(hreq(t + 10 + 700 * k, "prices", 1501, sid))
    for i in range(15):                                                       # покупатели этого события: удержание и оплата
        sid = f"p{i}"
        t, _ = human_warmup(sh2, sid, 0.0, 2)
        assert hold(sh2, t + 20, sid, 1501).hold == "granted"
        sh2.handle(hreq(t + 120, "pay", 1501, sid))
    assert 1501 not in sh2.event_monitor()["flagged"]                         # оплат достаточно


def test_anonymous_holds_capped_at_10_percent_of_event_seats():
    sh = Shield(know=Knowledge(capacity={5: 100}))
    t, _ = human_warmup(sh, "c1", 0.0, 3)
    assert hold(sh, t + 1, "c1", 5, seats=6).hold == "granted"
    t2, _ = human_warmup(sh, "c2", 0.0, 3)
    o = hold(sh, t2 + 1, "c2", 5, seats=6)                                    # 6 + 6 > 10% от 100 мест
    assert o.hold == "denied_anon_cap" and o.login_offer
    t3, _ = human_warmup(sh, "c3", 0.0, 3)
    assert hold(sh, t3 + 1, "c3", 5, seats=4).hold == "granted"               # 6 + 4 = 10
    t4, _ = human_warmup(sh, "c4", 0.0, 3)
    assert hold(sh, t4 + 1, "c4", 5, seats=6, account="capacc", verified_phone=True).hold == "granted"   # потолок только анонимным


def test_suspected_session_cannot_hold():
    sh = Shield()
    r = hreq(5.0, "hold", 3, "nojs", js_ok=False)
    assert sh.handle(r).hold == "denied_class"


# ---------------------------------------------------------------- ферма удержаний в симуляции
def test_hold_farm_locks_far_fewer_seats_under_shield_and_respects_cap():
    cfg = SimConfig(seed=5)
    exp = hold_farm_experiment(CAT_FULL, cfg, quick=True)
    v = exp["variants"]["anon_cheap"]["modes"]
    assert v["baseline"]["locked_seat_hours_bot"] > 10 * v["shield"]["locked_seat_hours_bot"]
    assert v["shield"]["holds_bot_granted"] < 0.1 * v["shield"]["holds_bot_attempts"]
    assert v["shield"]["bot_peak_locked_share_max"] <= 0.10 + 1e-9             # потолок анонимных удержаний
    assert v["baseline"]["bot_peak_locked_share_max"] >= v["shield"]["bot_peak_locked_share_max"]


CAT_FULL = Catalog(20261213, 1300)


# ---------------------------------------------------------------- привязка токена не к JA4
H3 = dict(ja4="chrome_win_h3", h2="h3_chrome")


def test_http2_to_http3_switch_never_gets_t4_and_no_recheck():
    sh = Shield()
    t, _ = human_warmup(sh, "sw", 0.0, 4)
    assert sh.handle(hreq(t + 5, "seatmap", 3, "sw", token="own", pop_key="k1")).tier == "D2s"
    outs = [sh.handle(hreq(t + 10 + 20 * i, "seatmap", 3, "sw", token="own", pop_key="k1", **H3)) for i in range(6)]
    outs += [sh.handle(hreq(t + 200 + 20 * i, "event", 80 + i, "sw", **H3)) for i in range(4)]
    assert all(o.status == 200 and o.level != "T4" and o.cls not in BOT for o in outs)
    assert not any(o.challenged for o in outs) and sh.stats["d2_bind_recheck"] == 0       # JA4 в привязку не входит
    # JA4 неизвестной таблице (протокол новее базы) тоже не даёт T4
    o = sh.handle(hreq(t + 400, "seatmap", 3, "sw", token="own", pop_key="k1", ja4="chrome_win_h3_unseen", h2="h3_chrome"))
    assert o.level != "T4" and o.status == 200


def test_token_bound_to_client_key_and_ua_family_mismatch_is_recheck_not_t4():
    sh = Shield()
    t, _ = human_warmup(sh, "pk", 0.0, 4)
    sh.handle(hreq(t + 5, "seatmap", 4, "pk", token="own", pop_key="k1"))
    o = sh.handle(hreq(t + 10, "seatmap", 4, "pk", token="own", pop_key="stolen"))       # другой ключ в браузере
    assert o.challenged and o.level != "T4" and o.status == 200 and sh.stats["d2_bind_recheck"] == 1
    fx = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0"
    o = sh.handle(hreq(t + 20, "seatmap", 4, "pk", token="own", pop_key="stolen", ua=fx))   # семейство UA другое
    assert o.challenged and o.level != "T4" and sh.stats["d2_bind_recheck"] == 2
    bad = sh.handle(hreq(t + 30, "seatmap", 4, "pk", token="own", pop_key="x2", headless_art=True, solve_p=0.0))
    assert bad.challenged and bad.level != "T4"                                          # не прошёл проверку: отказ, но не T4


def test_human_http3_cohort_in_simulation_not_blocked():
    cfg = SimConfig(seed=3, scale=0.2, include=("human_desktop", "human_h3_switch"), n_h3=200)
    reqs = build_traffic(cfg, CAT)
    assert any(r.ja4 == "chrome_win_h3" for r in reqs)
    sh = Shield(cfg.thresholds, cfg.weights, True, cfg.seed, make_knowledge(cfg, CAT))
    recs = [make_rec(r, sh.handle(r)) for r in reqs]
    a = per_agent(recs, CAT.n)["human_h3_switch"]
    assert a["blocked_T4"] == 0 and a["classified_bot_share"] == 0 and a["ok_200"] == 1.0
    assert sh.stats["d2_bind_recheck"] == 0


# ---------------------------------------------------------------- редкий отпечаток как ключ наказания
NEW = dict(ja4="chrome_125_new", h2="h2_chrome_new", hdr="hdr_chrome_new")


def test_new_browser_release_cohort_not_punished_collectively():
    sh = Shield()
    outs = []
    for i in range(25):                                                       # когорта людей с новым релизом, редкий отпечаток
        t, last = human_warmup_new(sh, f"nr{i}", i * 30.0, ip=f"res-n{i}")
        outs.append(last)
    # в кластере появляется бот с тем же отпечатком: honeypot, сессия забанена
    bot = sh.handle(hreq(900.0, "honeypot", None, "botx", ip="res-bot", **NEW))
    assert bot.cls == "confirmed_bot" and bot.level == "T4"
    ck = ("chrome_125_new", "h2_chrome_new", "hdr_chrome_new", "AS-RES-1")
    assert ("c", ck) not in sh.bans                                           # кластер в целом не наказан
    later = [sh.handle(hreq(1000.0 + 20 * i, "event", 5 + i, f"late{i}", ip=f"res-l{i}", **NEW)) for i in range(10)]
    assert all(o.status == 200 and o.cls not in BOT for o in outs + later)
    assert sh.clus[ck].rare is False


def human_warmup_new(sh, sid, t0, ip):
    t = t0
    last = None
    for i in range(4):
        t += 20
        last = sh.handle(hreq(t, "event", i + 1, sid, ip=ip, **NEW))
        sh.handle(hreq(t + 0.4, "prices", i + 1, sid, ip=ip, **NEW))
    return t, last


def test_rare_fingerprint_without_js_or_payments_is_still_punishable_as_cluster():
    sh = Shield()
    fk = dict(ja4="python_requests", h2="h2_py", hdr="hdr_pyreq", ua="python-requests/2.31", asn="AS-HOST-1")
    o = sh.handle(hreq(1.0, "honeypot", None, "bot1", ip="h-1", js_ok=False, inputs=0, statics=0, **fk))
    assert o.level == "T4"
    ck = ("python_requests", "h2_py", "hdr_pyreq", "AS-HOST-1")
    assert sh.clus[ck].rare and ("c", ck) in sh.bans
    # у кластера есть оплата: уже не редкий
    sh2 = Shield()
    sh2.handle(hreq(0.5, "event", 1, "buyer", **fk))
    sh2.clus[ck].payments = 1
    sh2.handle(hreq(1.0, "honeypot", None, "bot2", ip="h-2", js_ok=False, **fk))
    assert ("c", ck) not in sh2.bans


def test_new_release_cohort_in_simulation_not_blocked_or_classified_as_bot():
    cfg = SimConfig(seed=4, scale=0.2, include=("human_desktop", "human_new_release", "naive_scraper"), n_newrel=150)
    reqs = build_traffic(cfg, CAT)
    sh = Shield(cfg.thresholds, cfg.weights, True, cfg.seed, make_knowledge(cfg, CAT))
    recs = [make_rec(r, sh.handle(r)) for r in reqs]
    a = per_agent(recs, CAT.n)["human_new_release"]
    assert a["blocked_T4"] == 0 and a["classified_bot_share"] == 0 and a["challenged_T3"] == 0


# ---------------------------------------------------------------- лимиты D1-F и побочный канал D0
def test_d0_recomputed_on_same_tick_as_d1a_baseline_is_immediate():
    sh = Shield()
    t, _ = human_warmup(sh, "d0", 0.0, 3)
    o = sh.handle(hreq(t + 33, "event", 50, "d0"))
    assert o.tier == "D0" and 0 <= (t + 33) - o.data_t < Thresholds().d1a_period
    a = sh.handle(hreq(t + 34, "prices", 50, "d0"))
    assert a.data_t == o.data_t                                               # тот же такт и та же фаза, что у D1-A
    assert baseline_outcome(hreq(t + 33, "event", 50, "d0")).data_t == t + 33


def test_d0_visible_changes_and_side_channel_lag():
    ch = CAT_FULL.d0_changes()
    assert ch and ch == sorted(ch) and all(len(c) == 3 for c in ch)
    sc = d0_side_channel(CAT_FULL, periods=(60.0, 300.0))
    for P in ("60", "300"):
        row = sc["periods"][P]["all"]
        assert row["shield_median_s"] > row["baseline_median_s"] + 120          # такт 15 мин добавляет минуты
    assert sc["periods"]["60"]["all"]["shield_median_s"] < 900 + 60              # но не больше такта плюс период


# ---------------------------------------------------------------- модель стоимости
def test_cost_model_new_scenarios_one_account_and_hold_farm():
    th = Thresholds()
    cm = build_cost_model(th, cat=CAT_FULL)
    one = cm["scenarios"]["one_account_top150"]["regimes"]
    assert one["shield"]["accounts_needed"] == 1
    assert one["shield"]["price_lag_median_s"] < 600                           # свежие цены по топ-150 для одного аккаунта
    assert one["shield"]["usd_per_day"] > one["baseline"]["usd_per_day"]
    fp = cm["scenarios"]["stealth_fake_purchase"]["regimes"]["shield"]
    assert fp["fresh_coverage"] < 0.3 and fp["hold_windows_per_day"] == fp["sessions_for_full_d1_per_day"] * th.hold_anon_day
    assert cm["scenarios"]["stealth_anonymous"]["regimes"]["shield"]["fresh_coverage"] == 0.0
    hf = cm["hold_farm"]
    assert hf["sessions_shield_anonymous"] > 10 * hf["sessions_baseline"]
    assert hf["accounts_shield_high_demand"] > 100
    assert "2captcha" in cm["config"]["pricing_usd"]["reference"].lower()      # ссылки на цены сохранены
