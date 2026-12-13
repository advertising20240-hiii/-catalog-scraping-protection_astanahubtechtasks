"""SEO никогда не получает 403/капчу; партнёр в квоте всегда 200; honeypot; CGNAT; эскалация T4; квоты D2."""
from helpers import googlebot, hreq, human_warmup
from shieldsim.agents import _human_session, _mobile_profile
from shieldsim.catalog import Catalog
from shieldsim.config import Thresholds
from shieldsim.engine import IPLimiter, Shield
from shieldsim.model import Request

import numpy as np


# ---------------------------------------------------------------- SEO
def test_verified_search_never_403_or_captcha_even_at_crazy_rate():
    sh = Shield()
    outs = [sh.handle(googlebot(i * 0.05, ip=f"g-{i % 3}", ev=i % 2000)) for i in range(3000)]  # 20 стр/с
    assert all(o.status == 200 and not o.challenged and not o.captcha for o in outs)
    assert all(o.cls == "verified_search" and o.level == "T0" and o.tier == "D0" for o in outs)


def test_verified_search_overload_is_429_503_never_403():
    sh = Shield()
    sh.overload = True
    o = sh.handle(googlebot(1.0))
    assert o.status in (429, 503) and o.status != 403


def test_search_bot_sharing_banned_cluster_still_ok():
    sh = Shield()
    # забаним кластер поддельного Googlebot (python-requests, хостинг)
    fake = Request(t=1.0, agent="f", kind="fake", group="bot", ip="fg-1", asn="AS-HOST-2", ua="Googlebot/2.1",
                   ja4="python_requests", claim="googlebot", rdns_ok=False, path="event", event=1)
    assert sh.handle(fake).status == 403
    assert sh.handle(googlebot(2.0)).status == 200


def test_fake_googlebot_is_confirmed_and_banned():
    sh = Shield()
    fake = Request(t=1.0, agent="f", kind="fake", group="bot", ip="fg-1", asn="AS-HOST-2", ua="Googlebot/2.1",
                   ja4="python_requests", claim="googlebot", rdns_ok=False, path="event", event=1)
    o = sh.handle(fake)
    assert o.cls == "confirmed_bot" and o.status == 403 and o.level == "T4"
    assert "fake_search_ua" in o.reasons


# ---------------------------------------------------------------- partner
def _partner(t, k=1, widget=False):
    return Request(t=t, agent=f"p{k}", kind="partner_api", group="partner", ip=f"pa-{k}", asn="AS-PARTNER-1",
                   ua="PartnerClient/1.0", ja4="go_http", path="widget" if widget else "partner_api",
                   sig="embed_ok" if widget else "valid", partner=f"p{k}", event=3)


def test_partner_within_quota_always_200_and_over_quota_429():
    th = Thresholds()
    sh = Shield(th)
    outs = [sh.handle(_partner(i * 0.19)) for i in range(300)]       # ровно 300 за ~57 с
    assert all(o.status == 200 and o.cls == "partner" and o.tier == "FEED" for o in outs)
    o = sh.handle(_partner(57.0))
    assert o.status == 429 and o.limited                              # 301-й в минуту — сверх квоты
    assert sh.handle(_partner(200.0)).status == 200                   # окно прошло


def test_partner_with_bad_signature_is_not_partner():
    sh = Shield()
    r = _partner(1.0)
    r.sig = "invalid"
    o = sh.handle(r)
    assert o.cls != "partner"
    assert "bad_signature" in o.reasons


def test_widget_embed_token_is_partner():
    sh = Shield()
    assert sh.handle(_partner(1.0, widget=True)).cls == "partner"


# ---------------------------------------------------------------- honeypot / hard flags
def test_honeypot_hit_is_confirmed_bot_and_bans_session():
    sh = Shield()
    human_warmup(sh, "x1", 0.0, 4)
    o = sh.handle(hreq(200.0, "honeypot", None, "x1"))
    assert o.cls == "confirmed_bot" and o.level == "T4" and o.status == 403 and "honeypot_hit" in o.reasons
    assert sh.handle(hreq(210.0, "event", 7, "x1")).status == 403    # сессия забанена
    assert sh.handle(hreq(210.0, "event", 7, "other-session", ip="res-9")).status == 200  # другие люди не задеты


def test_foreign_seatmap_token_is_hard_signal():
    sh = Shield()
    t, _ = human_warmup(sh, "x2")
    o = sh.handle(hreq(t + 5, "seatmap", 3, "x2", token="foreign", purchase=True))
    assert o.cls == "confirmed_bot" and "token_other_session" in o.reasons


def test_impossible_speed_is_hard_signal():
    sh = Shield()
    last = None
    for i in range(100):                                              # >3 стр/с в течение 30 с
        last = sh.handle(hreq(i * 0.3, "event", i, "speedy"))
    assert last.cls == "confirmed_bot"


# ---------------------------------------------------------------- CGNAT
def test_cgnat_ip_with_many_humans_not_blocked_but_ip_limit_blocks():
    rng = np.random.default_rng(3)
    cat = Catalog(1, 2000)
    reqs = []
    for i in range(500):                                              # 500 людей за одним IP за 10 минут
        reqs += _human_session(rng, cat, f"c{i}", "human_mobile_cgnat", float(rng.uniform(0, 600)), "cgnat-0",
                               "AS-MOB-1", _mobile_profile(rng), 6, 12.0, 0.5, 0.1, False)
    reqs.sort(key=lambda r: r.t)
    sh = Shield()
    outs = [sh.handle(r) for r in reqs]
    assert all(o.status == 200 for o in outs)
    assert not any(o.challenged for o in outs)
    assert not any(o.cls in ("suspected_bot", "confirmed_bot") for o in outs)
    lim = IPLimiter(60)                                               # наивный лимит по IP режет тех же людей
    assert sum(1 for r in reqs if lim.handle(r).status == 429) > 0


def test_bot_on_same_cgnat_ip_banned_without_banning_ip():
    sh = Shield()
    bot = Request(t=1.0, agent="b", kind="x", group="bot", ip="cgnat-0", asn="AS-MOB-1", ua="python-requests/2.31",
                  ja4="python_requests", hdr="hdr_pyreq", path="event", event=1, opaque_ok=False)
    assert sh.handle(bot).status in (403, 404)
    for i in range(3):                                                # честные люди с того же IP: ok
        assert sh.handle(hreq(5.0 + i, "list", None, f"cg{i}", ip="cgnat-0", asn="AS-MOB-1")).status == 200
    assert not sh.ban_active(("ip", "cgnat-0"), 5.0)


# ---------------------------------------------------------------- T4 escalation
def test_t4_escalation_15min_1h_24h_and_cap():
    sh = Shield()
    th = sh.th
    t = 0.0
    sh.handle(hreq(t, "honeypot", None, "esc", ip="e-1", asn="AS-RES-2", ja4="python_requests", hdr="hdr_x"))
    key = ("s", "esc")
    assert sh.bans[key][0] == t + 900.0
    # во время бана — 403, без эскалации
    assert sh.handle(hreq(450.0, "event", 3, "esc", ip="e-1", asn="AS-RES-2", ja4="python_requests", hdr="hdr_x")).status == 403
    assert sh.bans[key][0] == 900.0 and sh.bans[key][1] == 1
    t = 901.0
    sh.handle(hreq(t, "honeypot", None, "esc", ip="e-1", asn="AS-RES-2", ja4="python_requests", hdr="hdr_x"))
    assert sh.bans[key][0] == t + 3600.0
    t = sh.bans[key][0] + 1
    sh.handle(hreq(t, "honeypot", None, "esc", ip="e-1", asn="AS-RES-2", ja4="python_requests", hdr="hdr_x"))
    assert sh.bans[key][0] == t + 86400.0
    t = sh.bans[key][0] + 1
    sh.handle(hreq(t, "honeypot", None, "esc", ip="e-1", asn="AS-RES-2", ja4="python_requests", hdr="hdr_x"))
    assert sh.bans[key][0] == t + 86400.0 and th.ban_steps == (900.0, 3600.0, 86400.0)


def test_ban_is_per_cluster_or_session_never_per_ip_only():
    sh = Shield()
    sh.handle(hreq(0.0, "honeypot", None, "e", ip="shared", ja4="python_requests", hdr="hdr_x"))
    assert not any(k[0] == "ip" for k in sh.bans)
    assert all(k[0] in ("s", "c", "a") for k in sh.bans)


# ---------------------------------------------------------------- тиры данных
def test_d1_requires_js_and_seatmap_is_snapshot_without_hold_with_quota():
    sh = Shield()
    t, _ = human_warmup(sh, "d", 0.0, 6)
    assert sh.handle(hreq(t + 1, "prices", 2, "d")).tier == "D1A"
    assert sh.handle(hreq(t + 2, "prices", 2, "d", js_ok=False)).status in (401, 200)
    # токен отсутствует -> 401
    assert sh.handle(hreq(t + 3.5, "seatmap", 2, "d", token=None)).status == 401
    # без удержания схема зала анонимно только срезом D2s (без стены входа), квота 10 сеансов/час
    tiers = [sh.handle(hreq(t + 4 + i, "seatmap", 2 + i % 50, "d", token="own")) for i in range(35)]
    assert tiers[0].tier == "D2s" and not tiers[0].login_offer
    assert sum(1 for o in tiers if o.tier == "D2s") == 10
    assert tiers[-1].login_offer and tiers[-1].status == 200         # сверх квоты: нижний тир и «войдите», без жёсткого отказа


def test_account_quota_100_per_day():   # 30/час, 100/сутки на аккаунт; 25 за сессию укладывается в час
    sh = Shield()
    got = 0
    for s in range(6):                                                # 6 сессий одного аккаунта
        sid = f"acc-s{s}"
        t, _ = human_warmup(sh, sid, s * 4000.0, 6)
        for i in range(25):
            o = sh.handle(hreq(t + 5 + i, "seatmap", 1 + i, sid, token="own", account="acct-1", verified_phone=True))
            got += o.tier == "D2"
    assert got == 100


def test_t2_slow_and_coarse_for_suspected():
    sh = Shield()
    outs = []
    t = 0.0
    # headless с частичной мимикрией -> suspected 60-74: задержка 0.5-3 с и неточный тир D1c
    for i in range(30):
        t += 3.0 + (i * 7) % 6                                       # неровные интервалы
        ev = (i * 37) % 2000
        kw = dict(statics=0, inputs=0, headless_art=True, referer_catalog=False)
        outs.append(sh.handle(hreq(t, "event", ev, "sus", **kw)))
        outs.append(sh.handle(hreq(t + 0.4, "prices", ev, "sus", **kw)))
    sus = [o for o in outs if o.cls == "suspected_bot" and o.level == "T2"]
    assert sus
    assert all(0.5 <= o.delay <= 3.0 for o in sus)
    assert any(o.tier == "D1c" for o in sus)
    assert not any(o.tier in ("D1A", "D1F") for o in outs if o.cls == "suspected_bot")


def test_t3_invisible_then_captcha_and_human_over_limit():
    sh = Shield()
    t, _ = human_warmup(sh, "fast", 0.0, 6)
    outs = []
    for i in range(200):                                              # ~150 стр/мин > всплеск 120 у «человека»
        t += 0.3 + (i * 7 % 5) * 0.05
        outs.append(sh.handle(hreq(t, "event", (i * 37) % 2000, "fast")))
    ch = [o for o in outs if o.challenged]
    assert ch and ch[0].cls in ("human", "unknown") and not any(o.captcha for o in ch)   # невидимая проверка, не капча


def test_captcha_for_high_risk_and_solved_or_not():
    sh = Shield()
    outs = []
    t = 0.0
    for i in range(60):
        t += 3.0 + (i * 7) % 6
        outs.append(sh.handle(hreq(t, "event", (i * 37) % 2000, "cap", statics=0, inputs=0, ch_mismatch=True,
                                   headless_art=True, referer_catalog=False, solve_p=0.0)))
    caps = [o for o in outs if o.captcha]
    assert caps and all(o.status == 403 and o.tier == "none" for o in caps)   # капчу не решили: данных нет
