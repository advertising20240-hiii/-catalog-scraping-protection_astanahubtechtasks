"""Рисунки 5–7 проектного документа из результатов симулятора.

Источник чисел: prototype/runs/latest/metrics.json (числа не вводятся вручную).
Запуск: python docs/sim_figures.py
Выход: docs/img/sim_headline.png, sim_adaptive.png, sim_tradeoff.png
"""
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter

matplotlib.rcParams["font.family"] = ["Segoe UI", "Arial", "DejaVu Sans"]
matplotlib.rcParams["font.size"] = 10.5

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "prototype" / "runs" / "latest" / "metrics.json"
OUT = Path(__file__).resolve().parent / "img"
OUT.mkdir(parents=True, exist_ok=True)

INK = "#1f2933"
MUTED = "#52606d"
C_BASE = "#9aa5b1"
C_IP = "#cbd2d9"
C_SHIELD = "#2f6f9f"
C_SNAP = "#8fb8d8"
C_FRESH = "#c0504d"
C_D0 = "#d9e2ec"
NOTE = "Симуляция на синтетических клиентах, не измерение на трафике Ticketon"
MODES = ["baseline", "iplimit", "shield"]
MODE_RU = ["Без защиты", "Лимит по IP", "Catalog Shield"]


def ru(x, digits=1):
    """Число с десятичной запятой."""
    s = f"{x:.{digits}f}"
    if digits and s.endswith("0" * digits):
        s = s[: -(digits + 1)]
    return s.replace(".", ",")


def pct_axis(ax, axis="y"):
    f = FuncFormatter(lambda v, _: f"{ru(v, 0)} %")
    (ax.yaxis if axis == "y" else ax.xaxis).set_major_formatter(f)


def clean(ax):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)


def bar_labels(ax, bars, fmt):
    for b in bars:
        h = b.get_height()
        ax.text(b.get_x() + b.get_width() / 2, h + 1.2, fmt(h), ha="center", va="bottom",
                fontsize=9, color=INK)


def headline(m):
    met = {k: m["modes"][k]["metrics"] for k in MODES}
    fig, axs = plt.subplots(2, 2, figsize=(14, 9.4))
    fig.suptitle("Основные метрики симуляции: три режима на одном трафике",
                 fontsize=14, fontweight="bold", color=INK, y=0.995)

    # (а) охват каталога ботами по видам данных
    ax = axs[0][0]
    w = 0.26
    d0 = [100 * met[k]["catalog_coverage_bot_d0"] for k in MODES]
    exact = [100 * met[k]["catalog_coverage_bot_exact"] for k in MODES]
    fresh = [100 * met[k]["catalog_coverage_bot_precise"] for k in MODES]
    snap_only = [e - f for e, f in zip(exact, fresh)]
    xs = range(3)
    b1 = ax.bar([x - w for x in xs], d0, w, color=C_D0, edgecolor=INK, label="D0: афиша, «цена от», статус")
    b2 = ax.bar(list(xs), snap_only, w, color=C_SNAP, edgecolor=INK, label="цены и места только срезом (D1-A, D2s)")
    b3 = ax.bar([x + w for x in xs], fresh, w, color=C_FRESH, edgecolor=INK, label="свежие данные (D1-F, D2 в реальном времени)")
    for bars in (b1, b2, b3):
        bar_labels(ax, bars, lambda h: f"{ru(h, 0)} %")
    ax.set_xticks(list(xs))
    ax.set_xticklabels(MODE_RU)
    ax.set_ylim(0, 150)
    ax.set_yticks([0, 20, 40, 60, 80, 100])
    pct_axis(ax)
    ax.set_title("(а) Доля каталога, полученная ботами за сутки", fontsize=11.5, color=INK)
    ax.legend(fontsize=8.8, loc="upper left", frameon=False, ncol=1)
    clean(ax)

    # (б) доля скрейпинга: истинная, классифицированная, ответы ботам
    ax = axs[0][1]
    truth = [100 * met[k]["scrape_share_truth"] for k in MODES]
    cls = [100 * met[k]["scrape_share"] for k in MODES]
    served = [100 * met[k]["scrape_share_served"] for k in MODES]
    b1 = ax.bar([x - w for x in xs], truth, w, color=C_BASE, edgecolor=INK, label="истинная доля ботов в запросах")
    b2 = ax.bar(list(xs), cls, w, color=C_SHIELD, edgecolor=INK, label="классифицировано как скрейпинг (scrape_share)")
    b3 = ax.bar([x + w for x in xs], served, w, color=C_SNAP, edgecolor=INK, label="доля успешных ответов, ушедших ботам")
    for bars in (b1, b2, b3):
        bar_labels(ax, bars, lambda h: f"{ru(h)} %")
    det = 100 * met["shield"]["scrape_detection_rate"]
    ax.text(1, 72, f"доля обнаружения: {ru(det)} % запросов ботов\n"
                   "(в режимах без защиты классификатор работает в режиме наблюдения)",
            ha="center", fontsize=9, color=MUTED)
    ax.set_xticks(list(xs))
    ax.set_xticklabels(MODE_RU)
    ax.set_ylim(0, 105)
    ax.set_yticks([0, 20, 40, 60])
    pct_axis(ax)
    ax.set_title("(б) Доля трафика, классифицированного как скрейпинг", fontsize=11.5, color=INK)
    ax.legend(fontsize=8.8, loc="upper left", frameon=False)
    clean(ax)

    # (в) свежесть данных у ботов, медиана, минуты
    ax = axs[1][0]
    groups = [("freshness_lag_bot", "обнаруженные боты"),
              ("freshness_lag_bot_all", "все боты"),
              ("freshness_lag_stealth_monitor", "необнаруженный\nстелс-монитор*"),
              ("freshness_lag_d0_bot", "только по D0\n(«цена от», статус)")]
    w2 = 0.26
    cols = [C_BASE, C_IP, C_SHIELD]
    for i, k in enumerate(MODES):
        vals = [met[k][g] / 60 for g, _ in groups]
        bars = ax.bar([j + (i - 1) * w2 for j in range(len(groups))], vals, w2, color=cols[i],
                      edgecolor=INK, label=MODE_RU[i])
        for b in bars:
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 6, ru(b.get_height(), 0),
                    ha="center", va="bottom", fontsize=8.5, color=INK)
    ax.set_xticks(range(len(groups)))
    ax.set_xticklabels([n for _, n in groups], fontsize=9.5)
    ax.set_ylabel("медиана задержки, мин", fontsize=10)
    ax.set_title("(в) С какой задержкой боты видят изменение цены или остатка", fontsize=11.5, color=INK)
    ax.legend(fontsize=9, frameon=False)
    ax.text(0.99, -0.2, "* период опроса стелс-монитора в симуляции 3 ч; задержка у него в основном своя",
            transform=ax.transAxes, ha="right", fontsize=8.5, color=MUTED)
    clean(ax)

    # (г) люди, поисковые роботы, партнёры (только Catalog Shield)
    ax = axs[1][1]
    s = met["shield"]
    items = [
        ("схема зала: реальное время", 100 * s["human_seatmap_realtime_share"], C_SHIELD),
        ("схема зала: срез раз в 60 с", 100 * s["human_seatmap_snapshot_share"], C_SNAP),
        ("схема зала: предложение войти", 100 * s["human_seatmap_login_offer_share"], C_FRESH),
        ("удержания людей отклонены\n(вход перед удержанием и лимиты)", 100 * s["holds_human_denied_share"], C_FRESH),
        ("проверка T3 у людей", 100 * s["human_challenge_rate"], C_FRESH),
        ("покупатели, принятые за ботов", 100 * s["human_fpr"], C_FRESH),
        ("seo_ok: ответы 200 поисковым роботам", 100 * s["seo_ok"], C_BASE),
        ("partner_ok: партнёры в квоте", 100 * s["partner_ok"], C_BASE),
    ]
    ys = list(range(len(items)))[::-1]
    for y, (name, v, c) in zip(ys, items):
        ax.barh(y, v, color=c, edgecolor=INK, height=0.6)
        ax.text(v + 1.5, y, f"{ru(v)} %", va="center", fontsize=9, color=INK)
    ax.set_yticks(ys)
    ax.set_yticklabels([n for n, _, _ in items], fontsize=9.3)
    ax.set_xlim(0, 118)
    pct_axis(ax, "x")
    ax.set_title("(г) Люди, поисковые роботы, партнёры (Catalog Shield)",
                 fontsize=11.5, color=INK)
    clean(ax)

    req = f"{m['meta']['requests']:,}".replace(",", " ")
    fig.text(0.5, 0.005, NOTE + f"; {req} запросов, {m['meta']['n_events']} событий, сутки",
             ha="center", fontsize=9, color=MUTED)
    fig.tight_layout(rect=(0, 0.02, 1, 0.97))
    fig.savefig(OUT / "sim_headline.png", dpi=150)
    plt.close(fig)


SHORT_S = {"S0": "S0 по умолчанию", "S1": "S1 медленнее", "S2": "S2 медленно\n+ мимикрия",
           "S3": "S3 полная\nмимикрия", "S4": "S4 + попытки\nудержаний, капчи"}

STEALTH_RU = {
    "anonymous": "44 анонимные\nсессии",
    "accounts": "9 аккаунтов\nс телефоном",
    "fake_purchase": "анонимно +\nпопытки удержаний",
    "one_account_top150": "1 аккаунт,\nтоп-150, 6 мин",
    "probe_30min": "зонд 8 сессий,\n240 событий, 30 мин",
    "probe_5min": "зонд 1 сессия,\n30 событий, 5 мин",
}


def adaptive(m):
    lad = m["adaptive_attacker"]["ladder"]
    fig, axs = plt.subplots(1, 2, figsize=(14, 5.6), gridspec_kw={"width_ratios": [1, 1.35]})
    fig.suptitle("Адаптивный атакующий и стелс-монитор цен", fontsize=14,
                 fontweight="bold", color=INK)

    ax = axs[0]
    names, base, shield, mult = [], [], [], []
    for k, v in lad.items():
        names.append(SHORT_S.get(k.split()[0], k))
        base.append(100 * v["baseline_same_behaviour"]["coverage_exact"])
        shield.append(100 * v["shield"]["coverage_exact"])
        mult.append(v["cost_multiplier_vs_same_behaviour"])
    xs = range(len(names))
    w = 0.38
    ax.bar([x - w / 2 for x in xs], base, w, color=C_BASE, edgecolor=INK, label="то же поведение без защиты")
    bs = ax.bar([x + w / 2 for x in xs], shield, w, color=C_SHIELD, edgecolor=INK,
                label="Catalog Shield (только срезом, свежих данных 0)")
    for b, k in zip(bs, mult):
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 2, f"{ru(b.get_height(), 0)} %\n×{ru(k)}",
                ha="center", va="bottom", fontsize=8.8, color=INK)
    ax.set_xticks(list(xs))
    ax.set_xticklabels(names, fontsize=9)
    ax.set_ylim(0, 130)
    ax.set_yticks([0, 20, 40, 60, 80, 100])
    pct_axis(ax)
    ax.set_ylabel("доля каталога с ценами за 24 ч")
    ax.set_title("(а) Headless на резидентских прокси «умнеет»\n«×» — во сколько раз дольше снимать каталог, чем без защиты",
                 fontsize=10.5, color=INK)
    ax.legend(fontsize=8.8, frameon=False, loc="upper left")
    clean(ax)

    ax = axs[1]
    var = m["stealth_monitor"]["variants"]
    order = [k for k in STEALTH_RU if k in var]
    lag_b = [var[k]["baseline_same_behaviour"]["freshness_lag_s"] / 60 for k in order]
    lag_s = [var[k]["shield"]["freshness_lag_s"] / 60 for k in order]
    cls = [100 * var[k]["shield"]["share_classified_bot"] for k in order]
    xs = range(len(order))
    ax.bar([x - w / 2 for x in xs], lag_b, w, color=C_BASE, edgecolor=INK, label="без защиты")
    bs = ax.bar([x + w / 2 for x in xs], lag_s, w, color=C_SHIELD, edgecolor=INK, label="Catalog Shield")
    for b, lb, c in zip(bs, lag_b, cls):
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 4,
                f"{ru(b.get_height(), 0)} мин\nбот: {ru(c, 0)} %", ha="center", va="bottom", fontsize=8.3, color=INK)
    ax.set_xticks(list(xs))
    ax.set_xticklabels([STEALTH_RU[k] for k in order], fontsize=8.6)
    ax.set_ylabel("медиана задержки свежести, мин")
    ax.set_ylim(0, max(lag_s + lag_b) * 1.35)
    ax.set_title("(б) Стелс-монитор цен: задержка свежести;\n«бот» — доля запросов, распознанных как бот",
                 fontsize=10.5, color=INK)
    ax.legend(fontsize=8.8, frameon=False, loc="upper right")
    clean(ax)
    fig.text(0.5, 0.005, NOTE + "; потоки открытые, адаптация задана набором сценариев",
             ha="center", fontsize=9, color=MUTED)
    fig.tight_layout(rect=(0, 0.03, 1, 0.95))
    fig.savefig(OUT / "sim_adaptive.png", dpi=150)
    plt.close(fig)


def tradeoff(m):
    sw = m["sensitivity"]["sweeps"]
    fig, ax = plt.subplots(figsize=(10.5, 6.2))
    series = [("risk_band_shift", "сдвиг границ риска, баллы", C_FRESH, "o"),
              ("human_limit_pm", "лимит страниц в минуту на человека", C_SHIELD, "s")]
    for key, name, col, mk in series:
        pts = sw[key]["points"]
        x = [100 * p["human_fpr"] for p in pts]
        y = [100 * p["catalog_coverage_bot_exact"] for p in pts]
        ax.plot(x, y, marker=mk, color=col, label=name, lw=1.4, ms=7)
        if key == "risk_band_shift":
            for p, xx, yy in zip(pts, x, y):
                star = " (по умолчанию)" if p["value"] == sw[key]["default"] else ""
                lab = f"{p['value']:+d}".replace("-", "−") + star
                ax.annotate(lab, (xx, yy), textcoords="offset points", xytext=(9, 4),
                            ha="left", fontsize=8.8, color=col)
        else:
            lo, hi = min(y), max(y)
            ch = max(100 * p["human_challenge_rate"] for p in pts)
            vals = ", ".join(str(p["value"]) for p in pts)
            ax.annotate(f"лимит {vals} страниц/мин: охват {ru(lo, 0)}–{ru(hi, 0)} %,\n"
                        f"ложных срабатываний на покупателях нет;\n"
                        f"при самом жёстком лимите проверку получили {ru(ch)} % людей",
                        (x[0], lo), textcoords="offset points", xytext=(40, -70),
                        fontsize=8.8, color=col, arrowprops=dict(arrowstyle="-", color=col, lw=0.8))
    ax.set_xscale("symlog", linthresh=1)
    ax.set_xlim(-0.2, 150)
    ax.set_xticks([0, 1, 3, 10, 30, 100])
    ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{ru(v, 0)} %"))
    pct_axis(ax)
    ax.set_ylim(0, 85)
    ax.set_xlabel("доля покупателей, принятых за ботов (human_fpr), шкала нелинейная (растянута около нуля)")
    ax.set_ylabel("доля каталога, по которой боты сценария\nполучили точные цены (включая срезы)", labelpad=10)
    ax.set_title("Компромисс «ложные срабатывания на людях — охват каталога ботами»",
                 fontsize=12.5, fontweight="bold", color=INK)
    ax.legend(frameon=False, fontsize=9.5, loc="lower right")
    ax.text(0.0, -0.17, NOTE + ". Охват суммарный по всем ботам сценария чувствительности, не на один кластер.",
            transform=ax.transAxes, fontsize=8.6, color=MUTED)
    clean(ax)
    fig.tight_layout()
    fig.savefig(OUT / "sim_tradeoff.png", dpi=150)
    plt.close(fig)


if __name__ == "__main__":
    data = json.loads(SRC.read_text(encoding="utf-8"))
    headline(data)
    adaptive(data)
    tradeoff(data)
    for n in ("sim_headline.png", "sim_adaptive.png", "sim_tradeoff.png"):
        p = OUT / n
        print(p, p.stat().st_size)
