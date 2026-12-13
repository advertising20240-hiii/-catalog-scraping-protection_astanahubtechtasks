"""Модель стоимости атаки: сколько сессий / прокси-трафика / аккаунтов / капч / CPU нужно атакующему,
чтобы получить полный каталог (цены по категориям D1 и наличие мест D2) с заданной свежестью, и что он получит.

ЭТО РАСЧЁТНАЯ МОДЕЛЬ НА ДОПУЩЕНИЯХ, не измерение и не прогноз. Все параметры в одном словаре COST_CONFIG;
каждая цена помечена как допущение, источники цен указаны в поле `reference`.
Из симуляции берутся только измеренные величины: доля обнаруженных сессий и число капч на сессию атакующего.

Правила, которые учитывает расчёт: анонимная сессия без удержания видит схему зала только срезом 60 с (D2s), реальное
время даёт активное удержание (анонимно: 1 активное, не более 3 в сутки, не более 10% мест события; события повышенного
спроса только аккаунту с подтверждённым телефоном: 2 активных, 10 в сутки); D1-F аккаунта: 150 событий в сутки и не более
12 обновлений события в час, сверх этого D1-A.
"""
from __future__ import annotations

from math import ceil

DAY = 86400.0

COST_CONFIG = {
    "label": "ASSUMPTIONS, not measurements. Prices from public price lists (see reference) or author estimates.",
    "catalog_events": 1300,
    "high_demand_share": 0.05,                 # доля событий «повышенного спроса», допущение
    "target_refresh_s": {"prices": 1800.0,     # цель атакующего: обновлять каждое событие раз в 30 мин
                         "seats": 1800.0},
    "pricing_usd": {
        "residential_proxy_per_gb": 4.0,       # ASSUMPTION
        "datacenter_proxy_per_gb": 0.5,        # ASSUMPTION
        "captcha_solve_per_1000": 2.0,         # ASSUMPTION (проектный документ ссылается на ~1-3 USD за 1000 решений)
        "verified_phone_account_each": 0.6,    # ASSUMPTION: аккаунт + подтверждённый телефон (SMS-сервис)
        "account_lifetime_days": 30.0,         # ASSUMPTION: срок жизни аккаунта до бана/отзыва
        "cpu_hour": 0.04,                      # ASSUMPTION: облачный vCPU-час
        "reference": "Резидентские прокси: $4/ГБ = pay-as-you-go Decodo и акционная цена Bright Data (прайс-листы вендоров, проверено 13.12.2026; прейскурант Bright Data $8/ГБ). Капча: 2Captcha $1-2.99 за 1000 reCAPTCHA v2, $1.45 за 1000 Turnstile (2captcha.com, 13.12.2026). Аккаунт с телефоном, vCPU-час, срок жизни аккаунта: оценки автора.",
    },
    "traffic_kb": {"api_call": 25.0,           # прямой вызов API без браузера (при отсутствии защиты)
                   "browser_poll": 150.0,      # карточка + JSON цен в браузере, статика в кэше, допущение
                   "browser_seat_poll": 200.0,
                   "hold_session": 500.0},     # сессия фермы удержаний за сутки (3 удержания), допущение
    "cpu_s": {"http_call": 0.02, "browser_poll": 3.0},
    "pace": {"max_polls_per_session_day": 700, # «человеческий темп»: не чаще одного опроса в ~2 мин на сессию
             "headless_session_pages": 40},    # headless меняет сессию примерно каждые 40 страниц
    "ip_limit_pm": 120,
    "max_inflation": 10.0,                     # потолок множителя «сожжённых» сессий из-за обнаружения
    "avg_event_seats": 1900,                   # допущение для расчёта фермы удержаний (в симуляции берётся из каталога)
    "farm_seats_per_hold": 10,
}


def _ip_count(req_per_min: float, limit: int) -> int:
    return max(1, ceil(req_per_min / (0.8 * limit)))


def _regime(sc: dict, regime: str, cfg: dict, th, meas: dict) -> dict:
    N = sc.get("events", cfg["catalog_events"])
    hd = N * cfg["high_demand_share"]
    Pp = sc.get("price_period", cfg["target_refresh_s"]["prices"])
    Ps = sc.get("seat_period", cfg["target_refresh_s"]["seats"])
    pr, kb, cpu = cfg["pricing_usd"], cfg["traffic_kb"], cfg["cpu_s"]
    out: dict = {"scenario": sc["name"], "regime": regime}
    if regime in ("baseline", "iplimit"):
        calls = N * DAY / Pp + N * DAY / Ps
        rpm = calls / 1440.0
        ips = 1 if regime == "baseline" else _ip_count(rpm, cfg["ip_limit_pm"])
        gb = calls * kb["api_call"] / 1e6
        usd_proxy = gb * pr["datacenter_proxy_per_gb"]
        usd_cpu = calls * cpu["http_call"] / 3600.0 * pr["cpu_hour"]
        out.update(sessions_for_full_d1_per_day=1, accounts_needed=0, ips_needed=ips, residential_gb_per_day=0.0,
                   datacenter_gb_per_day=gb, captcha_solves_per_day=0.0, browser_cpu_hours_per_day=0.0,
                   http_cpu_hours_per_day=calls * cpu["http_call"] / 3600.0, price_lag_median_s=Pp / 2.0,
                   seat_lag_median_s=Ps / 2.0, price_coverage=1.0, seat_coverage=1.0, fresh_coverage=1.0,
                   usd_breakdown={"proxy": usd_proxy, "cpu": usd_cpu, "accounts": 0.0, "captcha": 0.0},
                   quality="точные цены и места по всему каталогу, свежесть = период опроса")
        out["usd_per_day"] = usd_proxy + usd_cpu
        return out
    # --- Catalog Shield
    var = sc["variant"]
    acct_mode = var == "accounts"
    b = meas.get("share_blocked", 0.0)
    infl = min(cfg["max_inflation"], 1.0 / max(1e-9, 1.0 - b))   # обнаруженные сессии приходится заменять
    d1_q = th.d1_account_events_day if acct_mode else th.d1_anon_events_day
    principals = ceil(N / d1_q)                        # сессий (аноним) или аккаунтов для полного покрытия D1 за сутки
    if acct_mode:
        p_eff = max(Pp, 3600.0 / th.d1f_account_refresh_hour)       # D1-F: не более 12 обновлений события в час
    else:
        p_eff = max(Pp, 3600.0 / th.d1_anon_refresh_hour)           # анонимно: не более 4 обновлений/ч/событие
    polls = N * DAY / p_eff
    if sc["session_model"] == "rotating":
        pages = min(cfg["pace"]["headless_session_pages"], d1_q)
        sessions_day = ceil(polls / pages)             # каждая сессия живёт 30-40 страниц и сжигается
    else:
        sessions_day = max(principals, ceil(polls / cfg["pace"]["max_polls_per_session_day"]))
    # свежесть цен: D1-F только у аккаунта с телефоном (и в окне активного удержания); иначе срез D1-A
    hold_windows = 0
    if acct_mode:
        floor_p = th.d1f_ttl / 2.0
        fresh_cov = min(1.0, principals * d1_q / N)
    elif var == "fake_purchase":
        hold_windows = sessions_day * th.hold_anon_day              # окон удержания в сутки: D1-F и D2 в реальном времени
        fresh_cov = min(1.0, hold_windows / max(1.0, N - hd))
        floor_p = th.d1a_period / 2.0
    else:
        floor_p = th.d1a_period / 2.0
        fresh_cov = 0.0
    price_lag = floor_p + p_eff / 2.0
    # D2: квоты по уникальным сеансам; без удержания аноним видит только срез 60 с; повышенный спрос: реальное время только
    # аккаунту с подтверждённым телефоном
    seat_quota = th.account_quota_day if acct_mode else th.seatmap_quota_day
    n_seat = N if acct_mode else N - hd
    prin_seat = principals if sc["session_model"] != "rotating" else sessions_day
    cap = prin_seat * seat_quota                       # сеансов схемы зала в сутки при тех же ресурсах
    seat_cov = min(1.0, cap / max(1.0, N))
    r_day = cap / max(1.0, n_seat)                     # обновлений одного события в сутки
    seat_period = max(Ps, DAY / r_day) if r_day > 0 else DAY
    seat_lag = seat_period / 2.0 + (th.d2_batch_s if acct_mode else th.d2_slice_s) / 2.0
    sess_for_seat = ceil(n_seat * DAY / Ps / seat_quota)
    seat_polls = min(cap, n_seat * DAY / Ps)
    gb = (polls * kb["browser_poll"] + seat_polls * kb["browser_seat_poll"]) / 1e6 * infl
    cpu_h = (polls + seat_polls) * cpu["browser_poll"] / 3600.0 * infl
    accounts = (principals if acct_mode else 0)
    accounts_hd = ceil(hd * DAY / Ps / th.account_quota_day)    # аккаунты, чтобы видеть места событий повышенного спроса
    captchas = meas.get("captchas_per_session", 0.0) * sessions_day * infl
    usd_proxy = gb * pr["residential_proxy_per_gb"]
    usd_cpu = cpu_h * pr["cpu_hour"]
    usd_acc = accounts * pr["verified_phone_account_each"] / pr["account_lifetime_days"] * infl
    usd_cap = captchas / 1000.0 * pr["captcha_solve_per_1000"]
    out.update(sessions_for_full_d1_per_day=sessions_day, sessions_min_by_d1_quota=principals, accounts_needed=accounts, accounts_for_high_demand_seats=accounts_hd,
               ips_needed=sessions_day, residential_gb_per_day=gb, datacenter_gb_per_day=0.0,
               captcha_solves_per_day=captchas, browser_cpu_hours_per_day=cpu_h, http_cpu_hours_per_day=0.0,
               price_lag_median_s=price_lag, seat_lag_median_s=seat_lag, price_coverage=1.0 if sessions_day * d1_q >= N else
               sessions_day * d1_q / N, seat_coverage=seat_cov, fresh_coverage=fresh_cov, hold_windows_per_day=hold_windows,
               seat_sessions_needed_for_target=sess_for_seat,
               detection_inflation=infl, usd_breakdown={"proxy": usd_proxy, "cpu": usd_cpu, "accounts": usd_acc, "captcha": usd_cap})
    out["usd_per_day"] = usd_proxy + usd_cpu + usd_acc + usd_cap
    hd_txt = "места событий повышенного спроса анонимно только срезом 60 с" if not acct_mode else "места событий повышенного спроса доступны в реальном времени"
    if acct_mode:
        pq = f"цены по категориям ~{price_lag / 60:.1f} мин (D1-F 60-120 с + период опроса; {d1_q} событий/сутки и не более {th.d1f_account_refresh_hour} обновлений в час на аккаунт)"
    elif var == "fake_purchase":
        pq = (f"цены по категориям не свежее ~{price_lag / 60:.0f} мин (срез D1-A); свежие данные (D1-F/D2) только в окнах удержания: "
              f"{hold_windows} окон в сутки, {100 * fresh_cov:.0f}% событий")
    else:
        pq = f"цены по категориям не свежее ~{price_lag / 60:.0f} мин (срез D1-A 15 мин + период опроса)"
    out["quality"] = pq + f"; места: свежесть ~{seat_lag / 3600:.1f} ч, покрытие {100 * seat_cov:.0f}% каталога; {hd_txt}"
    return out


SCENARIOS = [
    {"name": "stealth_anonymous", "label": "Стелс-монитор, анонимно", "variant": "anonymous", "session_model": "persistent"},
    {"name": "stealth_accounts", "label": "Стелс-монитор, K аккаунтов с телефоном", "variant": "accounts", "session_model": "persistent"},
    {"name": "stealth_fake_purchase", "label": "Стелс-монитор + попытки удержать места", "variant": "fake_purchase",
     "session_model": "persistent"},
    {"name": "one_account_top150", "label": "1 дешёвый аккаунт опрашивает топ-150 событий каждые 6 мин", "variant": "accounts",
     "session_model": "persistent", "events": 150, "price_period": 360.0, "seat_period": 1800.0, "sim_key": "one_account_top150"},
    {"name": "adaptive_headless", "label": "Адаптивный headless с мимикрией и фермой капч", "variant": "anonymous",
     "session_model": "rotating"},
]


def hold_farm_cost(th, cfg: dict, avg_seats: float | None = None) -> dict:
    """Сколько сессий/аккаунтов нужно, чтобы держать 10% мест одного события круглые сутки (потолок анонимных удержаний),
    без защиты и с защитой; и сколько аккаунтов нужно для такой же блокировки события повышенного спроса."""
    C = avg_seats or cfg["avg_event_seats"]
    spp = cfg["farm_seats_per_hold"]
    pr = cfg["pricing_usd"]
    target = th.hold_anon_seat_share * C                       # мест, которые нужно держать непрерывно
    holds_per_day = target / spp * DAY / th.hold_ttl           # удержаний в сутки на событие
    base_sessions = ceil(target / spp)                         # без лимитов: сессия перезапускает удержание каждые 10 мин
    shield_sessions = ceil(holds_per_day / th.hold_anon_day)   # анонимно: 3 удержания в сутки на сессию
    shield_accounts = ceil(holds_per_day / th.hold_acct_day)   # событие повышенного спроса: 10 удержаний в сутки на аккаунт
    gb = shield_sessions * cfg["traffic_kb"]["hold_session"] / 1e6
    return {"event_seats": C, "locked_target_seats": target, "seats_per_hold": spp, "holds_needed_per_day": holds_per_day,
            "sessions_baseline": base_sessions, "sessions_shield_anonymous": shield_sessions,
            "accounts_shield_high_demand": shield_accounts,
            "usd_per_day_shield_anonymous": gb * pr["residential_proxy_per_gb"],
            "usd_per_day_shield_accounts": shield_accounts * pr["verified_phone_account_each"] / pr["account_lifetime_days"],
            "note": "анонимно потолок 10% мест события; на событиях повышенного спроса анонимные удержания запрещены"}


def build_cost_model(thresholds, stealth_exp: dict | None = None, adaptive: dict | None = None, cfg: dict | None = None,
                     cat=None) -> dict:
    """measured: из симуляции берём долю сожжённых сессий (блок T4) и капч на сессию атакующего под Catalog Shield."""
    cfg = cfg or COST_CONFIG
    res = {"config": cfg, "scenarios": {}, "note": "Расчётная модель на допущениях (см. config). Не измерение и не прогноз."}
    for sc in SCENARIOS:
        meas = {"share_blocked": 0.0, "captchas_per_session": 0.0}
        sim_cross = {}
        key = sc.get("sim_key") or (sc["variant"] if sc["name"].startswith("stealth") else None)
        if key and stealth_exp:
            v = (stealth_exp.get("variants") or {}).get(key)
            if v:
                meas["share_blocked"] = v["shield"]["share_blocked_T4"]
                sim_cross = {m: {"coverage_exact": v[k]["coverage_exact"], "coverage_precise": v[k]["coverage_precise"],
                                 "freshness_lag_s": v[k]["freshness_lag_s"], "share_classified_bot": v[k]["share_classified_bot"],
                                 "events_d2": v[k]["events_d2"]}
                             for m, k in (("baseline", "baseline_same_behaviour"), ("iplimit", "iplimit"), ("shield", "shield"))}
        if sc["name"] == "adaptive_headless" and adaptive:
            lad = adaptive.get("ladder", {})
            k2 = next((k for k in lad if k.startswith("S4")), next((k for k in reversed(list(lad)) if True), None))
            if k2:
                s = lad[k2]["shield"]
                meas["share_blocked"] = s["share_blocked_T4"]
                meas["captchas_per_session"] = s.get("captchas_shown", 0) / max(1, s.get("sessions_used", 1))
                sim_cross = {"shield": {"coverage_exact": s["coverage_exact"], "coverage_precise": s["coverage_precise"],
                                         "freshness_lag_s": s["freshness_lag_s"], "events_d2": s["events_d2"],
                                         "sessions_used": s.get("sessions_used"), "scenario_key": k2}}
                b = lad[k2]["baseline_same_behaviour"]
                sim_cross["baseline"] = {"coverage_exact": b["coverage_exact"], "freshness_lag_s": b["freshness_lag_s"]}
        rows = {rg: _regime(sc, rg, cfg, thresholds, meas) for rg in ("baseline", "iplimit", "shield")}
        res["scenarios"][sc["name"]] = {"label": sc["label"], "measured_inputs": meas, "regimes": rows,
                                        "simulation_cross_check": sim_cross}
    avg = None
    if cat is not None:
        cp = cat.capacity()
        avg = sum(cp.values()) / len(cp)
    res["hold_farm"] = hold_farm_cost(thresholds, cfg, avg)
    return res
