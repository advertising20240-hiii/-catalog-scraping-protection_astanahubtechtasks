"""Генераторы запросов типов клиентов (синтетические; параметры — допущения).

Каждый тип клиента порождает поток Request с заголовками/отпечатками, JS, статикой, паузами.
Потоки «открытые» (не реагируют на ответы): блокировка видна в метриках, но сам
тип клиента не адаптируется — адаптацию моделируем отдельным экспериментом (experiments.py).
"""
from __future__ import annotations

import numpy as np

from .catalog import Catalog
from .config import SimConfig
from .model import DAY, Request

DIURNAL = np.array([1, 1, 1, 1, 1, 2, 3, 5, 6, 6, 6, 7, 7, 7, 7, 7, 8, 9, 10, 10, 9, 7, 4, 2], float)
DIURNAL /= DIURNAL.sum()

UA_BASE_WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36"
UA_FIREFOX = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{v}.0) Gecko/20100101 Firefox/{v}.0"
UA_ANDROID = "Mozilla/5.0 (Linux; Android {a}; {m}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 Mobile Safari/537.36"
UA_IOS = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_{a} like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.{a} Mobile/15E148 Safari/604.1"
UA_GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
UA_YANDEX = "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)"
UA_DECLARED = "ExampleAIBot/1.0 (+https://example.org/bot.html; bot@example.org)"
ANDROID_MODELS = ["SM-S918B", "SM-A546E", "Pixel 7", "Redmi Note 12", "M2101K6G", "CPH2457", "V2250", "TECNO KG5"]

RES_ASNS = ["AS-RES-1", "AS-RES-2", "AS-RES-3"]


def _sample_starts(rng, n):
    h = rng.choice(24, size=n, p=DIURNAL)
    return h * 3600.0 + rng.uniform(0, 3600.0, n)


def _desktop_profile(rng):
    r = rng.random()
    if r < 0.6:
        return ("chrome_win", "h2_chrome", "hdr_chrome", UA_BASE_WIN.format(v=int(rng.integers(120, 125))))
    if r < 0.8:
        return ("firefox_win", "h2_firefox", "hdr_firefox", UA_FIREFOX.format(v=int(rng.integers(120, 126))))
    return ("chrome_win", "h2_chrome", "hdr_chrome", UA_BASE_WIN.format(v=int(rng.integers(118, 125))))


def _mobile_profile(rng):
    if rng.random() < 0.6:
        ua = UA_ANDROID.format(a=int(rng.integers(11, 15)), m=ANDROID_MODELS[int(rng.integers(0, len(ANDROID_MODELS)))],
                               v=int(rng.integers(120, 125)))
        return ("chrome_android", "h2_chrome", "hdr_chrome_m", ua)
    return ("safari_ios", "h2_safari", "hdr_safari", UA_IOS.format(a=int(rng.integers(0, 5))))


def _human_session(rng, cat, agent, kind, t0, ip, asn, prof, n_events, med, sigma, p_seat, authed,
                   group="human", solve_p=0.92, hd=frozenset(), h3=False):
    """Сессия человека. Просмотр схемы зала (D2s/D2), «лучшие доступные», удержание мест (50% смотрящих),
    оплата (65% удержаний; остальные истекают). На событии повышенного спроса анонимное удержание отклоняется:
    70% входят в аккаунт с подтверждённым телефоном и повторяют. h3=True: со середины сессии браузер переходит на HTTP/3."""
    ja4, h2, hdr, ua = prof
    sid = f"{agent}-s"
    base = dict(agent=agent, kind=kind, group=group, ip=ip, asn=asn, ua=ua, ja4=ja4, h2=h2, hdr=hdr,
                solve_p=solve_p, pop_key=f"{agent}-k")
    base3 = dict(base, ja4="chrome_win_h3", h2="h3_chrome")
    out = []
    evs = cat.sample_events(rng, n_events)
    acct = agent if authed else None
    vp = bool(authed and rng.random() < 0.8)         # у 80% аккаунтов подтверждён телефон (допущение)
    ak = dict(account=acct, verified_phone=vp)       # после входа аккаунт виден на всех запросах сессии
    t = t0
    direct_first = rng.random() < 0.3
    pending = 14                                 # статика первой загрузки (учитывается со следующим запросом)
    if not direct_first:
        out.append(Request(t=t, path="list", sid=None, js_ok=False, **base))
    for i, e in enumerate(evs):
        b = base3 if (h3 and i >= len(evs) // 2) else base
        if i == 0 and direct_first:
            out.append(Request(t=t, path="event", event=e, referer_catalog=False, sid=None, js_ok=False, **b))
        else:
            t += float(rng.lognormal(np.log(med), sigma))
            out.append(Request(t=t, path="event", event=e, referer_catalog=bool(rng.random() < 0.8), sid=sid,
                               js_ok=True, statics=pending, inputs=int(rng.random() < 0.92), **ak, **b))
            pending = int(rng.integers(2, 6))
        t += 0.4
        out.append(Request(t=t, path="prices", event=e, sid=sid, js_ok=True, inputs=1,
                           statics=(pending if (i == 0 and direct_first) else 0), **ak, **b))
        if i == 0 and direct_first:
            pending = int(rng.integers(2, 6))
        if rng.random() < p_seat:
            wants_hold = rng.random() < 0.5          # половина смотрящих схему удерживает места
            t += float(rng.uniform(8, 30))
            for k in range(1 + (int(rng.integers(1, 4)) if rng.random() < 0.5 else 0)):
                if k:
                    t += float(rng.uniform(10, 15))
                out.append(Request(t=t, path="seatmap", event=e, sid=sid, js_ok=True, inputs=1, token="own", **ak, **b))
            if rng.random() < 0.3:
                t += float(rng.uniform(2, 8))
                out.append(Request(t=t, path="best", event=e, sid=sid, js_ok=True, inputs=1, **ak, **b))
            if wants_hold:
                t += float(rng.uniform(5, 20))
                pays = bool(rng.random() < 0.65)
                hf = float(rng.uniform(60, 420)) if pays else 600.0
                seats = int(rng.integers(1, 5))
                hk = dict(path="hold", event=e, sid=sid, js_ok=True, inputs=1, seats=seats, hold_for=hf, pays=pays)
                out.append(Request(t=t, **hk, **ak, **b))
                if e in hd and not (ak["account"] and ak["verified_phone"]):
                    wants_hold = bool(rng.random() < 0.7)
                    if wants_hold:                    # вход в аккаунт с подтверждённым телефоном и повтор
                        ak = dict(account=agent, verified_phone=True)
                        t += float(rng.uniform(20, 60))
                        out.append(Request(t=t, **hk, **ak, **b))
                if wants_hold:
                    out.append(Request(t=t + float(rng.uniform(10, 30)), path="seatmap", event=e, sid=sid, js_ok=True,
                                       inputs=1, token="own", **ak, **b))
                    if pays:
                        out.append(Request(t=t + hf, path="pay", event=e, sid=sid, js_ok=True, inputs=1, **ak, **b))
        if i % 3 == 2:
            t += float(rng.lognormal(np.log(med), sigma))
            out.append(Request(t=t, path="list", sid=sid, js_ok=True, inputs=1, **ak, **b))
    return out


def gen_human_desktop(cfg, cat, rng):
    n = int(cfg.n_desktop * cfg.scale)
    hd = cat.high_demand(cfg.high_demand_top)
    out = []
    for i, t0 in enumerate(_sample_starts(rng, n)):
        vpn = rng.random() < 0.03
        asn = "AS-VPN-1" if vpn else RES_ASNS[int(rng.choice(3, p=[.5, .3, .2]))]
        ip = f"vpn-{int(rng.integers(0, 40))}" if vpn else f"res-{int(rng.integers(0, 6000))}"
        k = int(np.clip(rng.geometric(0.2), 1, 25))
        out += _human_session(rng, cat, f"hd{i}", "human_desktop", float(t0), ip, asn, _desktop_profile(rng), k,
                              25.0, 0.7, 0.15, rng.random() < 0.25, hd=hd)
    return out


def gen_human_h3(cfg, cat, rng):
    """Люди, у которых браузер посреди сессии переключается с HTTP/2 на HTTP/3 (JA4 меняется, ключ в браузере тот же)."""
    n = max(1, int(cfg.n_h3 * cfg.scale))
    hd = cat.high_demand(cfg.high_demand_top)
    out = []
    for i, t0 in enumerate(_sample_starts(rng, n)):
        out += _human_session(rng, cat, f"h3{i}", "human_h3_switch", float(t0), f"res-h3-{i}", RES_ASNS[i % 3],
                              ("chrome_win", "h2_chrome", "hdr_chrome", UA_BASE_WIN.format(v=int(rng.integers(120, 125)))),
                              int(rng.integers(6, 14)), 25.0, 0.7, 0.3, rng.random() < 0.5, hd=hd, h3=True)
    return out


def gen_human_newrelease(cfg, cat, rng):
    """Люди с новым релизом браузера: отпечаток (JA4, набор заголовков) редкий, в таблице L0 его ещё нет."""
    n = max(1, int(cfg.n_newrel * cfg.scale))
    hd = cat.high_demand(cfg.high_demand_top)
    out = []
    for i, t0 in enumerate(_sample_starts(rng, n)):
        out += _human_session(rng, cat, f"nr{i}", "human_new_release", float(t0), f"res-nr-{i}", RES_ASNS[i % 3],
                              ("chrome_125_new", "h2_chrome_new", "hdr_chrome_new", UA_BASE_WIN.format(v=125)),
                              int(rng.integers(4, 12)), 25.0, 0.7, 0.2, rng.random() < 0.3, hd=hd)
    return out


def gen_human_mobile(cfg, cat, rng):
    """Мобильные люди за CGNAT: сотни людей на один IP (6 IP на 3 оператора)."""
    n = int(cfg.n_mobile * cfg.scale)
    out = []
    for i, t0 in enumerate(_sample_starts(rng, n)):
        k_ip = int(rng.integers(0, 6))
        k = int(np.clip(rng.geometric(0.25), 1, 15))
        out += _human_session(rng, cat, f"hm{i}", "human_mobile_cgnat", float(t0), f"cgnat-{k_ip}",
                              f"AS-MOB-{k_ip // 2 + 1}", _mobile_profile(rng), k, 18.0, 0.7, 0.10, rng.random() < 0.2,
                              hd=cat.high_demand(cfg.high_demand_top))
    return out


def gen_human_power(cfg, cat, rng):
    n = max(1, int(cfg.n_power * cfg.scale))
    out = []
    for i, t0 in enumerate(_sample_starts(rng, n)):
        k = int(rng.integers(60, 141))
        out += _human_session(rng, cat, f"hp{i}", "human_power", float(t0), f"res-p{i}",
                              RES_ASNS[int(rng.integers(0, 3))], _desktop_profile(rng), k, 2.5, 0.5, 0.04, True,
                              hd=cat.high_demand(cfg.high_demand_top))
    return out


def _crawler(rng, cat, agent, kind, group, ips, asn, ua, ja4, claim, rdns_ok, n_events, n_bursts, burst_rps, base_rps_share=0.4,
             rdns_domain=None):
    """Краулер поисковика: robots.txt, списки, карточки; равномерно + пачками (всплески > 3 стр/с)."""
    base = dict(agent=agent, kind=kind, group=group, asn=asn, ua=ua, ja4=ja4, h2="h2_bot", hdr="hdr_bot",
                claim=claim, rdns_ok=rdns_ok, rdns_domain=rdns_domain)
    out = []
    evs = [int(x) for x in rng.permutation(cat.n)[:n_events]]
    lists = list(range(cat.n_list_pages))
    reqs = [("robots", None)] + [("list", p) for p in lists] + [("event", e) for e in evs]
    n_base = int(len(reqs) * base_rps_share)
    ts = list(np.sort(rng.uniform(0, DAY, n_base)))
    rest = len(reqs) - n_base
    per = max(1, rest // max(1, n_bursts))
    for b in range(n_bursts):
        t0 = float(rng.uniform(0, DAY - 600))
        ts += [t0 + j / burst_rps for j in range(per)]
    while len(ts) < len(reqs):
        ts.append(float(rng.uniform(0, DAY)))
    ts = sorted(ts)[:len(reqs)]
    for (path, x), t in zip(reqs, ts):
        out.append(Request(t=float(t), path=path, event=(x if path == "event" else None), ip=ips[int(rng.integers(0, len(ips)))],
                           referer_catalog=False, **base))
    return out


def gen_googlebot(cfg, cat, rng):
    return _crawler(rng, cat, "googlebot", "googlebot", "search", [f"g-{i}" for i in range(20)], "AS-SEARCH-G",
                    UA_GOOGLEBOT, "googlebot", "googlebot", True, int(cat.n * 1.0), 6, 8.0, rdns_domain="googlebot.com")


def gen_yandex(cfg, cat, rng):
    return _crawler(rng, cat, "yandexbot", "yandexbot", "search", [f"y-{i}" for i in range(10)], "AS-SEARCH-Y",
                    UA_YANDEX, "googlebot", "yandexbot", True, int(cat.n * 0.5), 3, 4.0, rdns_domain="yandex.ru")


def gen_fake_googlebot(cfg, cat, rng):
    """Только UA «Googlebot»: python-requests, хостинг, rDNS не проходит, перебирает числовые ID."""
    out, t = [], 3 * 3600.0
    for e in range(min(1500, cat.n)):
        t += float(rng.exponential(0.5))
        out.append(Request(t=t, agent="fakegbot", kind="fake_googlebot", group="bot", ip=f"fg-{e % 2}", asn="AS-HOST-2",
                           ua=UA_GOOGLEBOT, ja4="python_requests", h2="h2_py", hdr="hdr_pyreq", path="event", event=e,
                           opaque_ok=False, claim="googlebot", rdns_ok=False, referer_catalog=False))
    return out


def gen_partner_api(cfg, cat, rng):
    out = []
    for k in range(1, 6):
        base = dict(agent=f"papi{k}", kind="partner_api", group="partner", ip=f"pa-{k}", asn=f"AS-PARTNER-{k}",
                    ua="PartnerClient/1.0", ja4="go_http", h2="h2_go", hdr="hdr_go", sig="valid", partner=f"p{k}",
                    path="partner_api", referer_catalog=False)
        n = int(1800 * cfg.scale)
        start = float(rng.uniform(0, 18 * 3600))
        t = start
        burst_t = 14 * 3600.0
        for _ in range(n):
            t += float(rng.exponential(6.0))
            if k == 5 and burst_t - 300 < t < burst_t + 300:
                t = burst_t + 300
            out.append(Request(t=t, event=int(rng.integers(0, cat.n)), **base))
        if k == 5:  # всплеск 450 запросов за ~58 с: первые 300 в квоте, остальные — сверх
            for j in range(450):
                out.append(Request(t=burst_t + j * 0.129, event=int(rng.integers(0, cat.n)), over_quota=j >= 300, **base))
    return out


def gen_partner_widget(cfg, cat, rng):
    n = int(cfg.n_widget * cfg.scale)
    out = []
    for i, t0 in enumerate(_sample_starts(rng, n)):
        mob = rng.random() < 0.4
        prof = _mobile_profile(rng) if mob else _desktop_profile(rng)
        ja4, h2, hdr, ua = prof
        if mob:
            kk = int(rng.integers(0, 6))
            ip, asn = f"cgnat-{kk}", f"AS-MOB-{kk // 2 + 1}"
        else:
            ip, asn = f"res-{int(rng.integers(0, 6000))}", RES_ASNS[int(rng.integers(0, 3))]
        pk = f"pw{int(rng.integers(1, 4))}"
        t = float(t0)
        for _ in range(int(rng.integers(2, 5))):
            out.append(Request(t=t, agent=f"pw{i}", kind="partner_widget", group="partner", ip=ip, asn=asn, ua=ua, ja4=ja4,
                               h2=h2, hdr=hdr, path="widget", event=int(cat.sample_events(rng, 1)[0]), sig="embed_ok",
                               partner=pk, js_ok=True, inputs=1, statics=3, referer_catalog=False))
            t += float(rng.lognormal(np.log(15), 0.6))
    return out


def gen_declared_bot(cfg, cat, rng):
    """Честный не-поисковый бот: robots.txt, crawl-delay 12 с, только список/карточки."""
    out, t = [], 2 * 3600.0
    base = dict(agent="declared1", kind="declared_bot", group="declared", ip="db-1", asn="AS-HOST-3", ua=UA_DECLARED,
                ja4="go_http", h2="h2_go", hdr="hdr_go", claim="other_bot", referer_catalog=False)
    out.append(Request(t=t, path="robots", **base))
    for e in rng.permutation(cat.n)[:1500]:
        t += 12.0 + float(rng.uniform(0, 1.0))
        out.append(Request(t=t, path="event", event=int(e), **base))
    return out


def _pairs(path_prices: bool, e: int):
    return [("event", e), ("prices", e)] if path_prices else [("event", e)]


def gen_naive(cfg, cat, rng):
    p = cfg.naive
    out, t = [], 3600.0
    ja4 = "chrome_impersonated" if p.tls_impersonate else "python_requests"
    base = dict(agent="naive1", kind="naive_scraper", group="bot", ip="nv-1", asn="AS-HOST-1",
                ua="python-requests/2.31.0", ja4=ja4, h2="h2_py", hdr="hdr_pyreq", referer_catalog=False,
                opaque_ok=bool(p.harvest_ids))
    for ps in range(p.passes):
        t = 3600.0 + ps * 7 * 3600.0
        if p.harvest_ids:
            seq = []
            for lp in range(cat.n_list_pages):
                seq.append(("list", lp))
                if rng.random() < p.honeypot_follow_prob:
                    seq.append(("honeypot", None))
                for e in cat.order_by_date[lp * 20:(lp + 1) * 20]:
                    seq += _pairs(p.calls_prices_api, int(e))
        else:
            seq = [x for e in range(cat.n) for x in _pairs(p.calls_prices_api, e)]
        for (path, x) in seq:
            t += float(rng.exponential(1.0 / p.rps))
            out.append(Request(t=t, path=path, event=(x if path in ("event", "prices") else None), **base))
    return out


def gen_rotating(cfg, cat, rng, params=None, kind="rotating_scraper", agent="rot1"):
    p = params or cfg.rotating
    ja4 = "chrome_impersonated" if p.tls_impersonate else "go_http"
    uas = [UA_BASE_WIN.format(v=v) for v in range(100, 125)] + [UA_FIREFOX.format(v=v) for v in range(110, 126)] + \
          [UA_ANDROID.format(a=12, m=m, v=120) for m in ANDROID_MODELS]
    asns = (RES_ASNS if p.residential_ips else ["AS-HOST-1", "AS-HOST-2", "AS-HOST-3", "AS-HOST-4"])[:max(1, p.n_asn)]
    out, n_ip = [], 0
    t = 2 * 3600.0
    for ps in range(p.passes):
        for lp in range(cat.n_list_pages):
            seq = [("list", None)]
            if rng.random() < p.honeypot_follow_prob:
                seq.append(("honeypot", None))
            for e in cat.order_by_date[lp * 20:(lp + 1) * 20]:
                seq += _pairs(p.calls_prices_api, int(e))
            for path, x in seq:
                t += float(rng.exponential(1.0 / p.rps))
                n_ip += 1
                ua = uas[int(rng.integers(0, len(uas)))]
                out.append(Request(t=t, agent=agent, kind=kind, group="bot", ip=f"rp-{n_ip}",
                                   asn=asns[int(rng.integers(0, len(asns)))], ua=ua, ja4=ja4, h2="h2_scraper",
                                   hdr="hdr_scraper", path=path, event=x, referer_catalog=False, ch_mismatch=True,
                                   solve_p=p.solve_p))
    return out


def gen_rotating_imp(cfg, cat, rng):
    return gen_rotating(cfg, cat, rng, cfg.rotating_imp, "rotating_impersonated", "rot2")


def gen_headless(cfg, cat, rng, agent="hl1", kind="headless_residential"):
    p = cfg.headless
    out = []
    t = 3600.0
    t_end = t + p.hours * 3600.0
    mean_gap = 60.0 / p.pages_per_min
    sigma = float(np.sqrt(np.log(1 + p.jitter_cv ** 2)))
    order = [int(e) for e in cat.order_by_date]
    total_pages = int(p.passes * cat.n)
    idx = 0
    s_no = 0
    while idx < total_pages and t < t_end:
        s_no += 1
        stealth = rng.random() < p.stealth
        asn = RES_ASNS[int(rng.integers(0, max(1, p.n_asn)))]
        ua = UA_BASE_WIN.format(v=int(rng.integers(120, 125)))
        base = dict(agent=agent, kind=kind, group="bot", ip=f"hl-{s_no}", asn=asn, ua=ua, ja4="chrome_win",
                    h2="h2_chrome", hdr=("hdr_chrome" if stealth else "hdr_headless"), ch_mismatch=not stealth,
                    headless_art=not stealth, solve_p=p.captcha_solve_p)
        sid = f"{agent}-s{s_no}"
        out.append(Request(t=t, path="list", sid=None, js_ok=False, **base))
        t += float(rng.lognormal(np.log(mean_gap), sigma))
        seats_left = p.seatmaps_per_session
        for _ in range(p.rotate_pages):
            if idx >= total_pages or t >= t_end:
                break
            e = order[idx % cat.n]
            idx += 1
            st = 4 if rng.random() < p.load_static_prob else 0
            out.append(Request(t=t, path="event", event=e, sid=sid, js_ok=True, statics=st,
                               inputs=int(rng.random() < p.fake_input_prob), referer_catalog=True, **base))
            out.append(Request(t=t + 0.4, path="prices", event=e, sid=sid, js_ok=True,
                               inputs=int(rng.random() < p.fake_input_prob), **base))
            if seats_left > 0:
                seats_left -= 1
                if p.fake_purchase_start:             # «начало покупки» теперь = попытка удержать места (лимиты удержаний)
                    out.append(Request(t=t + 0.7, path="hold", event=e, sid=sid, js_ok=True, pays=False, hold_for=600.0,
                                       seats=2, inputs=int(p.fake_input_prob > 0), **base))
                out.append(Request(t=t + 0.9, path="seatmap", event=e, sid=sid, js_ok=True, token="own",
                                   inputs=int(p.fake_input_prob > 0), **base))
            t += float(rng.lognormal(np.log(mean_gap), sigma))
        t += float(rng.uniform(5, 30))   # смена IP/сессии
    return out


def gen_monitor(cfg, cat, rng):
    p = cfg.monitor
    out = []
    ja4 = "chrome_impersonated" if p.tls_impersonate else "python_requests"
    ua = UA_BASE_WIN.format(v=122) if p.tls_impersonate else "python-requests/2.31.0"
    base = dict(agent="mon1", kind="price_monitor", group="bot", ip="mon-1", asn="AS-HOST-4", ua=ua, ja4=ja4, h2="h2_py",
                hdr="hdr_scraper", sid="mon-s", js_ok=p.executes_js, ch_mismatch=True, referer_catalog=False)
    top = cat.popular[:p.top_k]
    t0 = 1800.0
    k = 0
    while True:
        tc = t0 + k * p.period_s * (1 + float(rng.uniform(-p.jitter, p.jitter)))
        if tc >= DAY:
            break
        for j, e in enumerate(top):
            out.append(Request(t=tc + j * 3.0, path="prices", event=e, **base))
            out.append(Request(t=tc + j * 3.0 + 1.0, path="seatmap", event=e, token=("own" if p.executes_js else None), **base))
        k += 1
    return out


def gen_distributed(cfg, cat, rng):
    p = cfg.dist
    out = []
    order = [int(e) for e in cat.order_by_date]
    per = max(1, cat.n // p.n_sessions)
    gap = 60.0 / p.pages_per_min
    for i in range(p.n_sessions):
        stealth = rng.random() < p.stealth
        asn = RES_ASNS[i % 3] if p.residential else f"AS-HOST-{i % 4 + 1}"
        base = dict(agent=f"ds{i}", kind="distributed_scraper", group="bot", ip=f"ds-{i}", asn=asn,
                    ua=UA_BASE_WIN.format(v=int(rng.integers(120, 125))), ja4="chrome_win", h2="h2_chrome",
                    hdr=("hdr_chrome" if stealth else "hdr_pw"), ch_mismatch=not stealth, headless_art=not stealth)
        sid = f"ds{i}-s"
        t = float(rng.uniform(1800, 20 * 3600))
        out.append(Request(t=t, path="list", sid=None, js_ok=False, **base))
        sl = order[i * per:(i + 1) * per]
        for e in sl:
            t += gap * float(rng.uniform(0.7, 1.3))
            st = 4 if rng.random() < p.load_static_prob else 0
            out.append(Request(t=t, path="event", event=e, sid=sid, js_ok=True, statics=st,
                               inputs=int(rng.random() < p.fake_input_prob), **base))
            out.append(Request(t=t + 0.4, path="prices", event=e, sid=sid, js_ok=True, **base))
        for e in sl[:p.seatmap_tries]:
            t += gap
            out.append(Request(t=t, path="seatmap", event=e, sid=sid, js_ok=True,
                               token=("foreign" if rng.random() < p.token_share_prob else "own"), **base))
    return out


def gen_google_user_fetcher(cfg, cat, rng):
    """user-triggered fetcher Google (rDNS googleusercontent.com): доверия нет, только D0 из кэша."""
    out = []
    ts = np.sort(rng.uniform(0, DAY, 150))
    for t in ts:
        out.append(Request(t=float(t), agent="gfetch", kind="google_user_fetcher", group="declared", ip=f"gu-{int(rng.integers(0, 4))}",
                           asn="AS-SEARCH-G", ua=UA_GOOGLEBOT, ja4="googlebot", h2="h2_bot", hdr="hdr_bot", path="event",
                           event=int(cat.sample_events(rng, 1)[0]), claim="googlebot", rdns_ok=True,
                           rdns_domain="googleusercontent.com", referer_catalog=False))
    return out


def gen_partner_legacy(cfg, cat, rng):
    """существующая интеграция вне реестра ключей: серверные запросы карточек (библиотечный TLS, хостинг),
    ровный темп и два всплеска. Без реестра выглядела бы как скрейпер; по реестру T2-T4 ей не положены."""
    out = []
    base = dict(agent="legacy1", kind="partner_legacy", group="partner", ip="lg-1", asn="AS-PARTNER-5", ua="LegacyWidget/0.9",
                ja4="python_requests", h2="h2_py", hdr="hdr_pyreq", sig="legacy", partner="legacy1", path="event",
                referer_catalog=False)
    t = float(rng.uniform(0, 600))
    while t < DAY - 60 and len(out) < 1800:
        t += float(rng.exponential(48.0))
        out.append(Request(t=t, event=int(cat.sample_events(rng, 1, unique=False)[0]), **base))
    for tb in (9 * 3600.0, 17 * 3600.0):
        for j in range(150):
            out.append(Request(t=tb + j * 0.4, event=int(rng.integers(0, cat.n)), **base))
    return out


def gen_stealth_monitor(cfg, cat, rng):
    """«Стелс-монитор цен» (описание рецензентов): настоящий Chrome (массовый отпечаток), человеческий темп,
    резидентские ASN, N сессий делят каталог, периодический опрос своих событий, анонимно.
    Варианты (cfg.stealth.variant): anonymous | accounts (K аккаунтов с подтверждённым телефоном) |
    fake_purchase (в каждом опросе «начинает покупку», не удерживая места)."""
    p = cfg.stealth
    out = []
    order = [int(e) for e in (cat.popular if p.popular_first else cat.order_by_date)]
    if not p.popular_first:
        rng.shuffle(order)
    if p.events_subset:
        order = order[:p.events_subset]
    n_s = p.n_accounts if p.variant == "accounts" else p.n_sessions
    per = (len(order) + n_s - 1) // n_s
    for i in range(n_s):
        sl = order[i * per:(i + 1) * per]
        if not sl:
            continue
        ua = UA_BASE_WIN.format(v=int(rng.integers(120, 125)))
        sid = f"sm{i}-s"
        acct = f"sm-acct{i}" if p.variant == "accounts" else None
        base = dict(agent=f"sm{i}", kind="stealth_monitor", group="bot", ip=f"smip-{i}", asn=RES_ASNS[i % 3], ua=ua,
                    ja4="chrome_win", h2="h2_chrome", hdr="hdr_chrome", sid=sid, js_ok=True, account=acct,
                    verified_phone=acct is not None)
        t_first = float(rng.uniform(min(600.0, p.period_s / 2), max(600.0, p.period_s)))
        out.append(Request(t=t_first - 5.0, path="list", **{**base, "sid": None, "js_ok": False, "account": None,
                                                              "verified_phone": False}))
        for e in sl:
            t = t_first + float(rng.uniform(0, p.period_s / 4))
            while t < DAY - 5:
                st = 4 if rng.random() < p.load_static_prob else 0
                inp = int(rng.random() < p.inputs_prob)
                out.append(Request(t=t, path="event", event=e, referer_catalog=True, statics=st, inputs=inp, **base))
                tt = t + 0.5
                if p.variant == "fake_purchase":
                    if rng.random() < p.hold_prob:       # попытка удержать места (лимиты: 1 активное, 3 в сутки)
                        out.append(Request(t=tt, path="hold", event=e, pays=False, hold_for=600.0, seats=2, inputs=inp, **base))
                        tt += 0.5
                    for _ in range(max(1, p.seat_polls_per_event)):
                        out.append(Request(t=tt, path="seatmap", event=e, token="own", inputs=inp, **base))
                        tt += 1.0
                out.append(Request(t=tt, path="prices", event=e, inputs=inp, **base))
                t += p.period_s * float(rng.uniform(1 - p.jitter, 1 + p.jitter))
    return out


def farm_targets(cfg, cat) -> list:
    """Цели фермы удержаний: популярные события малой вместимости (cheap) или события повышенного спроса."""
    p = cfg.farm
    hd = cat.high_demand(cfg.high_demand_top)
    if p.target == "high_demand":
        return [int(e) for e in cat.popular if e in hd][:p.n_targets]
    cap = cat.capacity()
    pool = [int(e) for e in cat.popular[:300] if e not in hd]
    pool.sort(key=lambda e: cap[e])
    return pool[:p.n_targets]


def gen_hold_farm(cfg, cat, rng):
    """Ферма удержаний (отказ в инвентаре): настоящий Chrome, резидентские ASN; каждая сессия/аккаунт держит места
    и не платит, повторяя попытку после истечения таймера удержания (10 мин). Закрытый поток: лимиты движка
    видны в числе отказов."""
    p = cfg.farm
    targets = farm_targets(cfg, cat)
    out = []
    if not targets:
        return out
    for i in range(p.n_sessions):
        sid = f"hf{i}-s"
        acct = f"hf-acct{i}" if p.use_accounts else None
        base = dict(agent=f"hf{i}", kind="hold_farm", group="bot", ip=f"hf-ip-{i}", asn=RES_ASNS[i % 3],
                    ua=UA_BASE_WIN.format(v=int(rng.integers(120, 125))), ja4="chrome_win", h2="h2_chrome", hdr="hdr_chrome",
                    sid=sid, js_ok=True, inputs=1, account=acct, verified_phone=acct is not None, pop_key=f"hf{i}-k")
        t = float(rng.uniform(60, 900))
        out.append(Request(t=t - 5.0, path="list", **{**base, "sid": None, "js_ok": False, "inputs": 0, "account": None,
                                                      "verified_phone": False}))
        ev0 = targets[i % len(targets)]
        out.append(Request(t=t - 3.0, path="event", event=ev0, referer_catalog=True, statics=3, **base))
        out.append(Request(t=t - 1.0, path="seatmap", event=ev0, token="own", **base))
        while t < DAY - 1:
            for k in range(max(1, p.slots)):
                out.append(Request(t=t + k, path="hold", event=targets[(i + k) % len(targets)], pays=False, hold_for=600.0,
                                   seats=p.seats, **base))
            t += 610.0 + float(rng.uniform(0, 20))
    return out


GENERATORS = {
    "human_desktop": gen_human_desktop,
    "human_mobile_cgnat": gen_human_mobile,
    "human_power": gen_human_power,
    "googlebot": gen_googlebot,
    "yandexbot": gen_yandex,
    "fake_googlebot": gen_fake_googlebot,
    "partner_api": gen_partner_api,
    "partner_widget": gen_partner_widget,
    "declared_bot": gen_declared_bot,
    "naive_scraper": gen_naive,
    "rotating_scraper": gen_rotating,
    "rotating_impersonated": gen_rotating_imp,
    "headless_residential": gen_headless,
    "price_monitor": gen_monitor,
    "distributed_scraper": gen_distributed,
    "google_user_fetcher": gen_google_user_fetcher,
    "partner_legacy": gen_partner_legacy,
    "stealth_monitor": gen_stealth_monitor,
    "human_h3_switch": gen_human_h3,
    "human_new_release": gen_human_newrelease,
    "hold_farm": gen_hold_farm,
}


def build_traffic(cfg: SimConfig, cat: Catalog) -> list[Request]:
    reqs: list[Request] = []
    for i, (name, fn) in enumerate(GENERATORS.items()):
        if cfg.include and name not in cfg.include:
            continue
        rng = np.random.default_rng([cfg.seed, i])
        reqs += fn(cfg, cat, rng)
    reqs = [r for r in reqs if 0 <= r.t < DAY]
    reqs.sort(key=lambda r: r.t)
    return reqs
