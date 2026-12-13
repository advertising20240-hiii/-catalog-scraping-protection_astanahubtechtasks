"""report.md и PNG-графики по результату run_all."""
from __future__ import annotations

import os

MODE_NAMES = {"baseline": "Без защиты", "iplimit": "Лимит по IP", "shield": "Catalog Shield"}
KIND_ORDER = ["human_desktop", "human_mobile_cgnat", "human_power", "googlebot", "yandexbot", "fake_googlebot",
              "partner_api", "partner_widget", "declared_bot", "naive_scraper", "rotating_scraper",
              "rotating_impersonated", "headless_residential", "price_monitor", "distributed_scraper", "stealth_monitor",
              "google_user_fetcher", "partner_legacy", "human_h3_switch", "human_new_release", "hold_farm"]


def pct(x, d=1):
    return "n/a" if x is None else f"{100 * x:.{d}f}%"


def num(x, d=1):
    return "n/a" if x is None else f"{x:,.{d}f}"


def lag(x):
    return "нет данных" if x is None else f"{x / 60:,.0f} мин"


def usd(x):
    return "n/a" if x is None else f"${x:,.0f}" if x >= 10 else f"${x:,.2f}"


def table(header, rows):
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    for r in rows:
        out.append("| " + " | ".join(str(c) for c in r) + " |")
    return "\n".join(out)


def _charts(res, out_dir) -> list[str]:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        return []
    files = []
    col = {"baseline": "#8a8f98", "iplimit": "#e0a030", "shield": "#2a6fdb"}
    # 1. заголовочные метрики
    fig, ax = plt.subplots(1, 2, figsize=(10, 3.8))
    mm = res["modes"]
    for i, (key, ttl) in enumerate((("catalog_coverage_bot_exact", "Доля каталога, снятая ботами\n(точные цены D1-A/D1-F/D2)"),
                                    ("scrape_share_served", "Доля отданных ответов, ушедшая ботам"))):
        vals = [100 * (mm[m]["metrics"][key] or 0) for m in MODE_NAMES]
        ax[i].bar([MODE_NAMES[m] for m in MODE_NAMES], vals, color=[col[m] for m in MODE_NAMES])
        for j, v in enumerate(vals):
            ax[i].text(j, v + 1, f"{v:.0f}%", ha="center")
        ax[i].set_ylim(0, 115)
        ax[i].set_title(ttl, fontsize=10)
        ax[i].set_ylabel("%")
    fig.suptitle("СИМУЛЯЦИЯ (синтетические клиенты)", fontsize=9)
    fig.tight_layout()
    p = os.path.join(out_dir, "headline.png")
    fig.savefig(p, dpi=110)
    plt.close(fig)
    files.append("headline.png")
    # 2. кривая компромисса
    sw = res["sensitivity"]["sweeps"]
    fig, ax = plt.subplots(1, 2, figsize=(11, 4))
    for key, c in zip(sw, ("#2a6fdb", "#d1495b", "#2e9e6b")):
        pts = sw[key]["points"]
        ax[0].plot([100 * p["human_challenge_rate"] for p in pts], [100 * p["catalog_coverage_bot_exact"] for p in pts],
                   "o-", color=c, label=key)
        ax[1].plot([100 * p["human_fpr"] for p in pts], [100 * p["catalog_coverage_bot_exact"] for p in pts],
                   "o-", color=c, label=key)
        for p in pts:
            if p["value"] == sw[key]["default"]:
                ax[0].plot(100 * p["human_challenge_rate"], 100 * p["catalog_coverage_bot_exact"], "k*", ms=12)
                ax[1].plot(100 * p["human_fpr"], 100 * p["catalog_coverage_bot_exact"], "k*", ms=12)
    ax[0].set_xlabel("human_challenge_rate, % сессий людей")
    ax[1].set_xlabel("human_fpr, % сессий людей (классифицированы как боты)")
    for a in ax:
        a.set_ylabel("catalog_coverage_bot (точные цены), %")
        a.grid(alpha=.3)
    ax[0].legend(fontsize=8)
    fig.suptitle("Компромисс по порогам (звезда = значение по умолчанию). СИМУЛЯЦИЯ", fontsize=9)
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "tradeoff.png"), dpi=110)
    plt.close(fig)
    files.append("tradeoff.png")
    # 3. адаптивный атакующий
    lad = res["adaptive_attacker"]["ladder"]
    names = list(lad)
    fig, ax = plt.subplots(1, 2, figsize=(11, 4))
    hrs = [lad[n]["shield"].get("hours_to_cover_catalog") or 0 for n in names]
    ax[0].bar(range(len(names)), hrs, color="#2a6fdb")
    ax[0].set_xticks(range(len(names)))
    ax[0].set_xticklabels([n.split(" ")[0] for n in names])
    ax[0].set_ylabel("часов до снятия всего каталога (точные данные)")
    ax[0].set_title("Цена адаптации (лестница мимикрии)", fontsize=10)
    cv = [100 * lad[n]["shield"]["coverage_exact"] for n in names]
    ax[1].bar(range(len(names)), cv, color="#d1495b")
    ax[1].set_xticks(range(len(names)))
    ax[1].set_xticklabels([n.split(" ")[0] for n in names])
    ax[1].set_ylabel("доля каталога за 24 ч, %")
    ax[1].set_title("Что получает адаптированный атакующий", fontsize=10)
    fig.suptitle("СИМУЛЯЦИЯ: защита поднимает цену, но решительного атакующего не останавливает", fontsize=9)
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "adaptive.png"), dpi=110)
    plt.close(fig)
    files.append("adaptive.png")
    return files


def write_report(res: dict, out_dir: str) -> None:
    M = {m: res["modes"][m]["metrics"] for m in MODE_NAMES}
    A = {m: res["modes"][m]["per_agent"] for m in MODE_NAMES}
    meta = res["meta"]
    L = []
    w = L.append
    w("# Catalog Shield: отчёт симуляции\n")
    w("> **Это СИМУЛЯЦИЯ на синтетических клиентах.** Параметры трафика, пороги весов и модель задержки — допущения "
      "прототипа, а не измерения на трафике Ticketon. Цифры показывают, что политика проектного документа *измерима* и как "
      "ведут себя её механизмы, но не прогнозируют реальные показатели.\n")
    w(f"Сид: `{meta['seed']}`, событий в каталоге: {meta['n_events']}, запросов в симуляции: {meta['requests']:,}, "
      f"режим quick: {meta['quick']}. Типы клиентов: {', '.join(meta['agents'])}.\n")
    w("## 1. Заголовочные метрики (проектный документ, раздел 9)\n")
    rows = []

    def row(label, key, f=pct, shield_only=False):
        rows.append([label] + [("-" if (shield_only and m != "shield") else f(M[m][key])) for m in MODE_NAMES])
    row("`scrape_share`: доля запросов каталога от suspected+confirmed (классификация; в «без защиты» и «лимит по IP» движок работает в режиме shadow)", "scrape_share")
    row("&nbsp;&nbsp;истинная доля ботов в запросах каталога (известна только симулятору)", "scrape_share_truth")
    row("&nbsp;&nbsp;доля обнаружения: истинные боты, классифицированные как suspected/confirmed", "scrape_detection_rate")
    row("**доля ответов 200, ушедшая ботам** (`scrape_share_served`)", "scrape_share_served")
    row("**`records_leaked`: событий со СВЕЖИМИ данными (D1-F или D2 в реальном времени) у ботов и у классифицированных как боты**", "records_leaked", lambda x: num(x, 0))
    row("**`records_snapshot`: событий, отданных ботам только срезом D1-A / D2s**", "records_snapshot", lambda x: num(x, 0))
    row("**`catalog_coverage_bot`, любые данные D1/D2** (доля каталога за сутки)", "catalog_coverage_bot")
    row("&nbsp;&nbsp;точные цены (включая срезы D1-A / D2s)", "catalog_coverage_bot_exact")
    row("**&nbsp;&nbsp;свежие данные: D1-F или D2 в реальном времени**", "catalog_coverage_bot_precise")
    row("&nbsp;&nbsp;публичный тир D0 (остаётся открытым по дизайну)", "catalog_coverage_bot_d0")
    row("**`freshness_lag_bot`, обнаруженные боты** (>= 50% запросов классифицированы как бот; только события, которые они получили)", "freshness_lag_bot", lag)
    row("&nbsp;&nbsp;все боты (включая необнаруженных)", "freshness_lag_bot_all", lag)
    row("**&nbsp;&nbsp;необнаруженный стелс-монитор** (3 ч период опроса в симуляции)", "freshness_lag_stealth_monitor", lag)
    row("&nbsp;&nbsp;только по публичному D0 («цена от», статус; такт 15 мин, «распродано» сразу): все боты", "freshness_lag_d0_bot", lag)
    row("`human_challenge_rate` (T3, все сессии людей)", "human_challenge_rate", lambda x: pct(x, 2))
    row("`human_block_rate` (T4 / блок режима)", "human_block_rate", lambda x: pct(x, 2))
    row("**`human_fpr` по покупателям** (сессии с завершённой оплатой = истинные люди; доля классифицированных suspected/confirmed)", "human_fpr", lambda x: pct(x, 2))
    row("&nbsp;&nbsp;число сессий-покупателей", "human_purchasers", lambda x: num(x, 0))
    row("&nbsp;&nbsp;T3 среди покупателей", "human_challenge_rate_purchasers", lambda x: pct(x, 2))
    row("&nbsp;&nbsp;`human_fpr` по всем сессиям людей (справочно)", "human_fpr_all_sessions", lambda x: pct(x, 2))
    row("**схема зала у людей: доля запросов с предложением войти** (цель около 0)", "human_seatmap_login_offer_share")
    row("&nbsp;&nbsp;получили срез D2s (обновление раз в 60 с)", "human_seatmap_snapshot_share")
    row("&nbsp;&nbsp;получили реальное время (D2: активное удержание или аккаунт с телефоном)", "human_seatmap_realtime_share")
    row("&nbsp;&nbsp;удержаний мест людей, отклонённых (повышенный спрос без аккаунта с телефоном, лимиты)", "holds_human_denied_share")
    row("доп.: сессий людей с 429", "human_limited_rate")
    row("`seo_ok`", "seo_ok")
    row("`partner_ok` (в квоте; включает переходный класс partner_legacy)", "partner_ok")
    row("запросов partner_legacy на уровнях T2-T4 (у лимита по IP это 429)", "partner_legacy_t2_t4", lambda x: num(x, 0))
    rows.append(["`latency_overhead_p95` (МОДЕЛЬ, мс): кэш / API", "-", "-",
                 f"{num(res['latency_model']['latency_overhead_p95']['cache_path_ms'], 2)} / "
                 f"{num(res['latency_model']['latency_overhead_p95']['api_path_ms'], 2)}"])
    w(table(["Метрика"] + list(MODE_NAMES.values()), rows))
    w("\nПояснения: боты считаются по истинным меткам симулятора (`group == bot`: скрейперы и поддельный Googlebot); "
      "честный `declared_bot` и проверенные поисковики не входят в «боты». "
      "`human_*` считаются по сессиям людей (desktop, mobile CGNAT, power-user); `human_fpr` оценивается по покупателям (сессии с завершённой оплатой). `scrape_share` показывается вместе с истинной долей ботов и долей обнаружения; `records_leaked` считает только СВЕЖИЕ данные (D1-F, D2 в реальном времени), срезы D1-A и D2s считает `records_snapshot`. "
      "Свежесть считается по моменту актуальности данных: срез D1-A (15 мин, фаза не привязана к изменениям), кэш D1-F, пакеты D2 10-15 с. "
      "`catalog_coverage_bot` включает публичные D0 только в отдельной строке: «цена от X» и статус остаются открытыми "
      "ради SEO, поэтому полностью закрыть каталог от D0-мониторинга нельзя.\n")
    w("![headline](headline.png)\n" if os.path.exists(os.path.join(out_dir, "headline.png")) or True else "")
    w("## 2. Результаты по типам клиентов\n")
    w("### 2.1 Catalog Shield\n")
    rows = []
    for k in KIND_ORDER:
        a = A["shield"].get(k)
        if not a:
            continue
        rows.append([k, a["group"], a["requests"], pct(a["ok_200"]), pct(a["blocked_T4"]), pct(a["challenged_T3"]),
                     pct(a["limited_429"]), pct(a["not_found_404"]), pct(a["classified_bot_share"]),
                     f"{a['events_exact']} (свежих {a['events_precise']})", "-" if a["requests_before_detection"] is None else a["requests_before_detection"]])
    w(table(["тип клиента", "группа", "запросов", "200", "T4 блок", "T3", "429", "404", "классиф. как бот", "событий с точными данными",
             "запросов до обнаружения"], rows))
    h3, nr = A["shield"].get("human_h3_switch"), A["shield"].get("human_new_release")
    if h3 and nr:
        w("\nДва контрольных набора людей: `human_h3_switch` (браузер посреди сессии переходит с HTTP/2 на HTTP/3, JA4 меняется; токен D2 привязан к сессии, "
          "ключу в браузере и семейству UA, не к JA4) и `human_new_release` (новый релиз браузера, редкий отпечаток, которого нет в таблице L0). "
          f"Блок T4: {pct(h3['blocked_T4'], 2)} и {pct(nr['blocked_T4'], 2)}; проверка T3: {pct(h3['challenged_T3'], 2)} и {pct(nr['challenged_T3'], 2)}; "
          f"классифицированы как бот: {pct(h3['classified_bot_share'], 2)} и {pct(nr['classified_bot_share'], 2)}. "
          "Кластер используется как ключ T4 только для отпечатка без сессий с cs_js и без оплат, поэтому такие люди коллективно не наказываются.")
    w("\nДля `stealth_monitor` важно, что «классиф. как бот» близко к 0: он не обнаружен; см. раздел 4.2.")
    w("\n### 2.2 Сколько событий с точными ценами получил каждый тип клиентов и с каким лагом свежести: три режима\n")
    rows = []
    for k in KIND_ORDER:
        if k in A["shield"] and A["shield"][k]["group"] in ("bot",):
            rows.append([k] + [f"{A[m][k]['events_exact']} ({pct(A[m][k]['coverage_exact'], 0)}), лаг {lag(A[m][k]['freshness_lag_s'])}" for m in MODE_NAMES] +
                        [pct(A["iplimit"][k]["ok_200"]), pct(A["iplimit"][k]["limited_429"])])
    w(table(["тип клиента", "без защиты", "лимит по IP", "Catalog Shield", "200 при лимите по IP", "429 при лимите по IP"], rows))
    w("\nЧитать так: дешёвые скрейперы (naive, rotating на библиотечном TLS, поддельный Googlebot, price_monitor без JS) "
      "закрываются почти полностью, но это не победа над сильным противником. «Смешанные» кластеры (отпечаток реального "
      "браузера у миллионов людей) целиком не банятся, поэтому headless с мимикрией и стелс-монитор остаются незамеченными: "
      "см. разделы 4 и 4.2. Для них работают тиры данных и квоты, а не классификация.\n")
    w("## 3. Модель задержки (МОДЕЛЬ, не измерение)\n")
    lm = res["latency_model"]
    rows = []
    for k, ttl in (("cache_path", "Кэшируемые страницы (список, карточка)"), ("api_path", "API (цены D1, схемы зала D2)")):
        v = lm[k]
        rows.append([ttl, v["requests"], pct(v["decision_cache_hit_rate"]), num(v["p50_ms"], 2), num(v["p95_ms"], 2),
                     f"≤ {v['target_ms']:.0f}", "да" if v["within_target"] else "нет"])
    w(table(["путь", "запросов (люди+поисковики)", "доля кэша решений (из симуляции)", "p50, мс", "p95, мс", "цель, мс",
             "в цели"], rows))
    w("\nКонстанты (мс, медиана/σ лог-нормали): " + "; ".join(f"{k}={v[0]}/{v[1]}" for k, v in lm["constants_ms"].items()) +
      ". Это допущения, реальную добавку нужно мерить в shadow-режиме на стенде/в проде. Намеренная задержка T2 "
      "(0.5–3 с) в метрику не входит: она применяется только к suspected_bot.\n")
    w("## 4. Адаптивный атакующий (headless на резидентских прокси)\n")
    ad = res["adaptive_attacker"]
    w("Атакующий последовательно «умнеет»: замедляется, имитирует ввод, грузит статику, чаще меняет сессию, затем "
      "добавляет имитацию начала покупки и ферму капч. Для каждого сценария мы измеряем, сколько ему стоит получить "
      "каталог: запросов/час, часов до полного снятия точных данных, задержку свежести. Сравнение: тот же атакующий "
      "без защиты и самый быстрый атакующий без защиты "
      f"({num(next(iter(ad['rate_sweep'].values()))['reference_fastest_unprotected_hours'], 2)} ч на каталог). "
      "Потоки открытые (атакующий не реагирует на блокировки внутри прогона): адаптация смоделирована набором сценариев.\n")
    rows = []
    for n, v in ad["ladder"].items():
        s = v["shield"]
        rows.append([n, num(s["requests_per_hour"], 0), pct(s["coverage_exact"], 0), num(s["hours_to_cover_catalog"], 1),
                     f"x{num(v['cost_multiplier_vs_same_behaviour'], 1)}",
                     f"x{num(v['cost_multiplier_vs_fastest_unprotected'], 1)}", lag(s["freshness_lag_s"]),
                     s["events_d2"], s["sessions_used"], pct(s["share_blocked_T4"], 0), pct(s["share_challenged_T3"], 0),
                     s["captchas_solved"]])
    w(table(["сценарий", "запросов/час", "каталог за 24 ч", "часов до всего каталога", "x от защиты",
             "x vs быстрый без защиты", "свежесть (медиана лага)", "схем зала D2", "сессий/IP", "блок T4", "T3",
             "решённых капч"], rows))
    w("\n![adaptive](adaptive.png)\n")
    w("**Как читать честно.** «Цена vs быстрый без защиты» включает *добровольное* замедление самого атакующего; вклад "
      "именно защиты виден в колонке «x от защиты» (сравнение с тем же поведением без защиты).\n")
    w("1. **S0, S1 (headless без мимикрии):** часть запросов обнаруживается, сессии баном обрубаются, а квота D1 (30 событий/сутки "
      "на анонимную сессию) не даёт одной сессии забрать больше 30 событий; время на каталог растёт относительно того же поведения без "
      "защиты (колонка «x от защиты»). Замедление ему не помогает: темп не главный признак.")
    w("2. **S2, S3 (мимикрия: ввод, статика, нет headless-артефактов, короткие сессии):** классификация его не видит "
      "(блоков 0%). Каталог ему отдаётся только срезом D1-A и только квотами по сессиям: за 24 ч он набирает ту долю, на которую "
      "хватает числа сессий × 30 событий. Его цена: инженерия мимикрии, резидентские прокси, десятки сессий.")
    w("3. **S4 (+ попытки удержать места):** «начало покупки» без удержания ничего не открывает; атакующему нужны удержания (1 активное и не более 3 в сутки на анонимную сессию, "
      "не более 10% мест события, события повышенного спроса только аккаунтам с телефоном). Реальное время D2 он видит только в окнах удержания; "
      "в остальное время получает срез D2s (60 с) в тех же квотах 10 сеансов/час и 30/сутки.")
    w("4. **Свип по скорости (4.1):** при мимикрии и смене сессии каждые ~100 страниц пороги темпа начинают кусаться только "
      "около 240 стр/мин; ниже этого атакующему не нужно замедляться, чтобы остаться под порогами. Охват ограничен квотой D1, а не темпом.")
    w("\n**Итог: определённый атакующий не останавливается на 100%.** Защита надёжно закрывает дешёвые классы "
      "(библиотечный TLS, ротация без мимикрии, поддельные боты, мониторинг без JS), заставляет остальных вкладываться в "
      "мимикрию и сессии и ограничивает самое ценное (D2) квотой и привязкой к покупке. Публичный тир D0 остаётся открытым.\n")
    w("### 4.1 Свип по скорости (мимикрия фиксирована, меняется стр/мин)\n")
    rows = []
    for r, v in ad["rate_sweep"].items():
        s = v["shield"]
        rows.append([r, num(s["requests_per_hour"], 0), pct(s["coverage_exact"], 0), num(s["hours_to_cover_catalog"], 1),
                     f"x{num(v['cost_multiplier_vs_fastest_unprotected'], 1)}", lag(s["freshness_lag_s"]),
                     pct(s["share_blocked_T4"], 0), pct(s["share_challenged_T3"], 0)])
    w(table(["стр/мин", "запросов/час", "каталог за 24 ч", "часов до всего каталога", "цена vs быстрый без защиты",
             "лаг свежести", "блок T4", "T3"], rows))
    w("\n")
    w("### 4.2 Стелс-монитор цен\n")
    st = res["stealth_monitor"]
    w("Настоящий отпечаток Chrome (массовый кластер: решения принимаются по сессии), человеческий темп (событие + цены + ввод + "
      "статика), резидентские ASN, N сессий делят каталог, периодический опрос своих событий, без cookie-обхода: сессии настоящие. "
      "Варианты: анонимно (44 сессии), 9 аккаунтов с подтверждённым телефоном, анонимно + попытки удержать места, 1 аккаунт на топ-150 событий, зонды 30 и 5 мин. "
      "Период опроса в симуляции 3 ч (жёсткая нагрузка на прогон); более частый опрос считает `costmodel.py`. Люди в фоне масштаб 0.3. "
      "Колонки «без защиты» и «лимит по IP»: то же поведение атакующего.\n")
    rows = []
    for name, v in st["variants"].items():
        sh_, b_, l_ = v["shield"], v["baseline_same_behaviour"], v["iplimit"]
        rows.append([v["title"], v["sessions_used"], pct(sh_["share_classified_bot"], 1), pct(sh_["share_blocked_T4"], 1),
                     num(sh_["max_risk"], 0), pct(sh_["coverage_exact"], 0), pct(sh_["coverage_precise"], 0), sh_["events_d2"],
                     lag(b_["freshness_lag_s"]), lag(l_["freshness_lag_s"]), lag(sh_["freshness_lag_s"]),
                     pct(sh_["share_login_offer"], 1)])
    w(table(["вариант", "сессий", "классиф. как бот", "блок T4", "макс. риск", "точные цены (D1-A/F/D2)", "свежие (D1-F/D2)",
             "событий с D2", "лаг без защиты", "лаг IP-лимит", "лаг Shield", "D0 + «войдите»"], rows))
    w("\nПо-событийный монитор (только аналитика): запросы D1 / просмотры человеком / завершённые оплаты, флаг при >= 8 запросах D1, "
      "менее одной оплаты на 4 запроса D1 и >= 6 запросах D1 к событию от одной сессии.\n")
    rows = []
    for name, v in st["variants"].items():
        e = v["event_monitor"]
        rows.append([v["title"], e["d1_requests"], e["views"], e["purchase_starts"], e["flagged_events"],
                     f"{e['flagged_true_targets']} из {e['target_events']}"])
    w(table(["вариант", "запросов D1 (все)", "просмотров карточки (все)", "оплат (все)", "флагов", "из них события стелс-монитора"], rows))
    w("\nСигналы, сработавшие у Shield в прогоне варианта (число расчётов риска, не сессий): " +
      "; ".join(f"{n}: " + ", ".join(f"{k}={x}" for k, x in v["signals_hit"].items()) for n, v in st["variants"].items()) + ".\n")
    w("**Вывод.** Стелс-монитор не обнаруживается: сумма очков ниже порога suspected (60), столбец «макс. риск»; его ограничивают тиры данных, а не классификация: "
      "анонимная сессия получает срез D1-A с возрастом до 15 мин (фаза не привязана к изменениям), квота 30 событий/сутки и "
      "<= 4 обновлений/час, схема зала только срезом D2s (60 с) в квоте 10/ч и 30/сутки. Реальное время (D1-F, D2) анонимной сессии доступно только по событию, "
      "где у неё есть активное удержание: 1 активное и не более 3 в сутки, не более 10% мест события, на событиях повышенного спроса только аккаунту с телефоном. "
      "Вариант «попытки удержать места» поэтому даёт свежие данные только в окнах удержания (3 в сутки на сессию); удержания не оплачиваются, истекают и после двух подряд добавляют +20 к риску сессии. "
      "В вариантах с опросом 3 ч лаг определяется его собственным периодом, срез добавляет до 15 мин. Зонд 30 мин показывает эффект "
      "среза D1-A и квоты D1; зонд 5 мин упирается в лимит 4 обновлений/час на событие (D0 + «войдите»). "
      "Аккаунты с подтверждённым телефоном получают D1-F (кэш 60-120 с), но не более 150 событий в сутки и 12 обновлений события в час, сверх этого D1-A: "
      "«1 дешёвый аккаунт на топ-150» получает свежие цены по 150 самым популярным событиям (лаг порядка минут) за стоимость одного аккаунта и браузерного опроса: "
      "это остаточный риск, который ограничивают стоимость телефона, мониторинг аккаунтов и квоты, а не классификация. "
      "Монитор по событиям считает в знаменателе завершённые оплаты, поэтому попытки удержать места его не обнуляют. Остаточный риск: небольшие срезы каталога и медленный опрос остаются незамеченными.\n")
    w("### 4.3 Ферма удержаний (отказ в инвентаре)\n")
    hf = res["hold_farm"]
    w("Много сессий (или аккаунтов) удерживают места и не платят, повторяя попытку после таймера 10 мин. Закрытый поток: лимиты движка видны в числе отказов. "
      "Метрики: число выданных удержаний, заблокированные место-часы, пик доли мест события, занятой фермой, и что видят люди в том же прогоне. Потолок анонимных удержаний: "
      f"{pct(next(iter(hf['variants'].values()))['anon_hold_cap_share'], 0)} мест события.\n")
    rows = []
    for name, v in hf["variants"].items():
        for mode in MODE_NAMES:
            x = v["modes"][mode]
            rows.append([v["title"] if mode == "baseline" else "", MODE_NAMES[mode], x["holds_bot_attempts"], x["holds_bot_granted"],
                         num(x["locked_seat_hours_bot"], 0), pct(x["bot_locked_share_of_catalog_seat_hours"], 3), pct(x["bot_peak_locked_share_max"], 1),
                         pct(x["farm_classified_bot_share"], 0), pct(x["holds_human_denied_share"], 0)])
    w(table(["вариант", "режим", "попыток удержать", "выдано", "заблокировано место-часов", "доля место-часов каталога", "пик доли мест события",
             "ферма классифицирована как бот", "удержания людей отклонены"], rows))
    w("\nОтказы фермы в Catalog Shield по причинам: " + "; ".join(
        f"{v['title']}: " + ", ".join(f"{k.replace('denied_', '')}={n}" for k, n in v["modes"]["shield"]["holds_bot_denied_reasons"].items())
        for v in hf["variants"].values()) + ".")
    w("\nФерма не обнаруживается классификацией (сумма очков ниже порога), её ограничивают лимиты удержаний: сутки на сессию, потолок доли мест, запрет анонимных удержаний на повышенном спросе. "
      "Удержания людей, отклонённые по причине `account_required`, это покупатели повышенного спроса без аккаунта с телефоном: им предлагается войти (требует ли покупка аккаунт уже сегодня — вопрос к заказчику), просмотр схемы при этом входа не требует.\n")
    w("### 4.4 Побочный канал: публичный D0 («цена от», статус)\n")
    d0 = res["d0_side_channel"]
    w("Публичные «цена от» и статус пересчитываются в тот же такт 15 мин, что и D1-A, кроме «распродано» (сразу). Расчёт: идеальный опрос D0 с заданным периодом, "
      f"изменений, видимых в D0 за сутки: {d0['d0_visible_changes']} (из них «распродано»: {d0['immediate_sold_out']}).\n")
    rows = []
    for P, v in d0["periods"].items():
        for lab, ttl in (("all", "все события"), ("top150", "топ-150")):
            rows.append([f"{P} с", ttl, v[lab]["changes"], lag(v[lab]["baseline_median_s"]), lag(v[lab]["shield_median_s"])])
    w(table(["период опроса D0", "события", "изменений", "лаг без защиты (медиана)", "лаг с тактом 15 мин (медиана)"], rows))
    w("\nСвежесть, доступная только из D0, не лучше такта 15 мин (в среднем +7.5 мин к периоду опроса); более свежего побочного канала, чем D1-A, нет. "
      "Измеренный в симуляции лаг ботов по D0 есть в таблице раздела 1.\n")
    w("## 5. Чувствительность порогов\n")
    w("Сценарий: люди + Googlebot + headless (имитирует покупку, снимает схемы зала) + распределённый скрейпер + "
      "price_monitor. Звезда на графике: значение по умолчанию.\n")
    for key, sw in res["sensitivity"]["sweeps"].items():
        w(f"### {key}: {sw['description']} (по умолчанию {sw['default']})\n")
        rows = [[p["value"], pct(p["human_challenge_rate"], 2), pct(p["human_fpr"], 2), pct(p["human_limited_rate"], 2),
                 pct(p["catalog_coverage_bot"], 0), pct(p["catalog_coverage_bot_exact"], 0), p["records_leaked_d2"],
                 pct(p["seo_ok"], 0)] for p in sw["points"]]
        w(table(["значение", "human_challenge_rate", "human_fpr (покупатели)", "human 429", "catalog_coverage_bot", "из них точные цены",
                 "схем зала D2 у ботов", "seo_ok"], rows))
        w("")
    w("![tradeoff](tradeoff.png)\n")
    w("Вывод: сдвиг границ риска вниз сильно режет охват ботов, но быстро увеличивает человеческие ложные срабатывания "
      "(резкий «обрыв» около −30: у любого посетителя без cs_js базовый риск уже 35). Лимит страниц/мин почти не влияет на "
      "ботов с мимикрией (скорость не главный признак), но задевает power-user. Квота сеансов схем зала в этом сценарии на охват не влияет: "
      "реальное время ограничено удержанием, а не квотой.\n")
    w("## 6. Лимит по IP как наивная база: свип порога\n")
    rows = [[k, pct(v["human_block_rate"], 2), pct(v["catalog_coverage_bot"], 0), pct(v["catalog_coverage_bot_exact"], 0),
             pct(v["scrape_share_served"], 0), pct(v["seo_ok"], 1), pct(v["partner_ok"], 1)]
            for k, v in res["ip_limit_sweep"].items()]
    w(table(["лимит, запросов/мин на IP", "human_block_rate (сессий людей с 429)", "catalog_coverage_bot", "из них точные",
             "доля ответов ботам", "seo_ok", "partner_ok"], rows))
    w("\nЛимит по IP либо пропускает распределённых/ротирующих/headless (высокий порог), либо бьёт по людям за CGNAT "
      "(низкий порог, здесь ≤ 30): в симуляции 6 мобильных IP делят ~1200 людей. Партнёрские IP в белом списке (допущение).\n")
    w("## 7. Модель стоимости атаки (расчётная, на допущениях)\n")
    cm = res["cost_model"]
    cfgc = cm["config"]
    w("**Это расчёт на допущениях `COST_CONFIG`, не измерение и не прогноз.** Цены: прокси резидентский "
      f"${cfgc['pricing_usd']['residential_proxy_per_gb']}/ГБ, дата-центр ${cfgc['pricing_usd']['datacenter_proxy_per_gb']}/ГБ, "
      f"капча ${cfgc['pricing_usd']['captcha_solve_per_1000']}/1000, аккаунт с подтверждённым телефоном ${cfgc['pricing_usd']['verified_phone_account_each']} "
      f"(срок жизни {cfgc['pricing_usd']['account_lifetime_days']:.0f} дн.), vCPU-час ${cfgc['pricing_usd']['cpu_hour']}: все допущения; "
      f"источники: **{cfgc['pricing_usd']['reference']}**. Цель атакующего: каждое из {cfgc['catalog_events']} событий каждые "
      f"{cfgc['target_refresh_s']['prices'] / 60:.0f} мин (цены и места). Режимы: без защиты (прямые вызовы API с дата-центра), лимит по IP "
      f"(ротация IP), Catalog Shield (настоящий браузер, резидентские прокси, сессии/аккаунты под квоты). "
      "Измеренные в симуляции входы: доля сожжённых сессий и капч на сессию.\n")
    rows = []
    for sn, sc in cm["scenarios"].items():
        for rg in ("baseline", "iplimit", "shield"):
            c = sc["regimes"][rg]
            rows.append([sc["label"], MODE_NAMES[rg], c["sessions_for_full_d1_per_day"], c["accounts_needed"],
                         c.get("accounts_for_high_demand_seats", "-") if rg == "shield" else "-",
                         lag(c["price_lag_median_s"]), f"{c['seat_lag_median_s'] / 3600:.1f} ч",
                         f"{100 * c['seat_coverage']:.0f}%", f"{100 * c['fresh_coverage']:.0f}%",
                         num(c["residential_gb_per_day"], 1) if rg == "shield" else
                         f"0 (DC {num(c['datacenter_gb_per_day'], 1)} ГБ)", num(c["captcha_solves_per_day"], 0),
                         num(c["browser_cpu_hours_per_day"], 1), usd(c["usd_per_day"])])
    w(table(["сценарий", "режим", "сессий/сутки (полный D1; по квоте D1 минимум 44 анонимных или 9 аккаунтов, остальное темп)", "аккаунтов (подтв. телефон)", "аккаунтов для мест событий повышенного спроса (не в $)", "свежесть цен (медиана)", "свежесть мест (медиана)",
             "покрытие мест", "свежие данные D1-F/D2 (доля событий)", "резидентский трафик, ГБ/сутки", "капч/сутки", "CPU браузера, ч/сутки", "$/сутки"], rows))
    hfc = cm["hold_farm"]
    w("\nФерма удержаний (расчёт): чтобы держать 10% мест одного события "
      f"({num(hfc['locked_target_seats'], 0)} мест из {num(hfc['event_seats'], 0)}, по {hfc['seats_per_hold']} мест в удержании) круглые сутки, нужно "
      f"{num(hfc['holds_needed_per_day'], 0)} удержаний в сутки. Без защиты: {hfc['sessions_baseline']} сессий. С защитой: "
      f"{hfc['sessions_shield_anonymous']} анонимных сессий (3 удержания в сутки на сессию; потолок 10% мест), около {usd(hfc['usd_per_day_shield_anonymous'])}/сутки; "
      f"на событии повышенного спроса анонимно нельзя, нужно {hfc['accounts_shield_high_demand']} аккаунтов с телефоном (10 удержаний в сутки на аккаунт), около "
      f"{usd(hfc['usd_per_day_shield_accounts'])}/сутки на их содержание. Цена в деньгах невелика, но требует сотен сессий или аккаунтов.")
    w("\nЧто получает атакующий (качество данных):\n")
    for sn, sc in cm["scenarios"].items():
        for rg in ("baseline", "shield"):
            w(f"- {sc['label']}, {MODE_NAMES[rg]}: {sc['regimes'][rg]['quality']}.")
    w("\nРасшифровка $/сутки (Catalog Shield): " + "; ".join(
        f"{sc['label']}: " + ", ".join(f"{k} {usd(v)}" for k, v in sc["regimes"]["shield"]["usd_breakdown"].items())
        for sc in cm["scenarios"].values()) + ".")
    w("\nСверка с симуляцией (измеренное на синтетическом трафике, период опроса стелс-монитора 3 ч): " + "; ".join(
        f"{sc['label']} / Shield: охват {pct(sc['simulation_cross_check'].get('shield', {}).get('coverage_exact'), 0)}, "
        f"лаг {lag(sc['simulation_cross_check'].get('shield', {}).get('freshness_lag_s'))}"
        for sc in cm["scenarios"].values() if sc["simulation_cross_check"]) + ".")
    w("\nЧестная оговорка: защита делает полный и свежий сбор дороже, медленнее и заметнее при масштабе, но не невозможным. Главный эффект "
      "приходится на свежесть мест (D2: квоты по уникальным сеансам, повышенный спрос только аккаунтам) и на число сессий/аккаунтов; "
      "цены по категориям (D1) остаются доступными со срезом 15 мин за небольшие деньги: $/сутки в таблице при заданных допущениях "
      "это порядок величины, а не оценка бюджета конкретного конкурента.\n")
    w("## 8. Таблица признаков с идентификаторами\n")
    w(table(["ID", "группа", "имя причины в движке", "суть"], [list(x) for x in res["signal_table"]]))
    w("\nСимулятор берёт веса проектного документа (раздел 4.3, приложение Г.1) там, где они определены: NV1, NV4, NV6, добавка +20 за два подряд истёкших удержания, N1, N2. Остальные веса в `config.Weights` заданы самим симулятором и отличаются от стартовых; идентификаторы признаков совпадают с документом.\n")
    w("## 9. Ограничения (читать обязательно)\n")
    for t in [
        "Все типы клиентов синтетические: разработаны автором, а не извлечены из логов Ticketon. Реальные скрейперы и люди ведут себя иначе.",
        "Все числа параметров (темпы, доли мимикрии, веса риска, константы задержки, квоты партнёров) — допущения. Ни одно не откалибровано на трафике Ticketon.",
        "Веса признаков, кроме перечисленных в разделе 8, и пороги внутри классов заданы самим симулятором (проектный документ задаёт границы классов, лестницу и стартовые веса) и подобраны так, чтобы механизмы были видны; другая настройка даст другие числа.",
        "Потоки запросов открытые: клиенты не реагируют на блокировки в рамках прогона. Адаптация атакующего смоделирована как набор сценариев, а не обучающийся противник.",
        "Определённый атакующий (полная мимикрия, живые браузеры, ферма капч) не останавливается на 100%: он платит временем и деньгами. D0 остаётся публичным по дизайну (SEO).",
        "Сессии людей одиночные и без повторных визитов; нет реального CDN, кэша, ASN-справочников и репутации IP, rDNS и подписей Web Bot Auth: результат проверки подан флагом.",
        "`latency_overhead_p95` — модель на предполагаемых константах, не измерение.",
        "Мобильное приложение (D4) моделируется как «ещё один клиент» тех же API; аттестация приложения и подписи запросов приложения в симуляции не реализованы.",
        "Свежесть (`freshness_lag_bot`) считается только по событиям, которые бот хотя бы раз получил; без последующего наблюдения лаг цензурируется концом суток.",
        "Конверсия, Core Web Vitals и индексация (бизнес-метрики, раздел 9.4 проектного документа) в офлайн-симуляции не измеряются: они требуют A/B с контрольной группой на проде (holdout 20 % на 4 недели, затем 5 %). Holdout в симуляции не моделируется; `human_fpr` оценивается по покупателям (сессии с покупкой считаются людьми), но у покупателей нет независимой разметки.",
        "Модель стоимости атаки (раздел 7 этого отчёта; раздел 6.7 проектного документа) это формулы на допущенных ценах и квотах, не измерение. Цены резидентских прокси взяты из прайса Decodo (pay-as-you-go, 4 долл. США за ГБ), цены капчи из прайса 2Captcha; остальные цены (аккаунт с телефоном, vCPU-час, срок жизни аккаунта) оценки автора.",
        "Необнаруженность стелс-монитора зависит от весов, заданных симулятором: сумма очков у него близка к порогу, другая настройка весов обнаружит его раньше, но заденет и людей. Это не доказательство, что в реальности он останется незамеченным или будет пойман.",
    ]:
        w(f"- {t}")
    w("")
    files = _charts(res, out_dir)
    text = "\n".join(L)
    if not files:
        text = text.replace("![headline](headline.png)\n", "(графики не построены: matplotlib недоступен)\n")
        text = text.replace("\n![adaptive](adaptive.png)\n", "\n").replace("![tradeoff](tradeoff.png)\n", "")
    with open(os.path.join(out_dir, "report.md"), "w", encoding="utf-8") as f:
        f.write(text)
