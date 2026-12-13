"""Рисует схемы для проектного документа Catalog Shield в docs/img/*.png.

Запуск: python docs/diagrams.py
Зависимости: matplotlib (шрифт с кириллицей: Segoe UI / Arial / DejaVu Sans).
"""
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle

matplotlib.rcParams["font.family"] = ["Segoe UI", "Arial", "DejaVu Sans"]
matplotlib.rcParams["font.size"] = 11

OUT = Path(__file__).resolve().parent / "img"
OUT.mkdir(parents=True, exist_ok=True)

INK = "#1f2933"
MUTED = "#52606d"
C_EDGE = "#dbe9f6"
C_RISK = "#fde8cf"
C_POL = "#e3f1df"
C_DATA = "#efe3f6"
C_OBS = "#eceff1"
C_EXT = "#ffffff"


def box(ax, x, y, w, h, title, body="", color=C_EXT, title_size=12, body_size=10):
    p = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.12",
                       linewidth=1.2, edgecolor=INK, facecolor=color)
    ax.add_patch(p)
    if body:
        ax.text(x + w / 2, y + h - 0.18, title, ha="center", va="top",
                fontsize=title_size, fontweight="bold", color=INK)
        ax.text(x + w / 2, y + h - 0.62, body, ha="center", va="top",
                fontsize=body_size, color=MUTED, linespacing=1.35)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center",
                fontsize=title_size, fontweight="bold", color=INK)


def arrow(ax, x1, y1, x2, y2, color=INK, ls="-", lw=1.3):
    a = FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=14,
                        linewidth=lw, color=color, linestyle=ls)
    ax.add_patch(a)


def label(ax, x, y, text, ha="center", size=9.5, color=MUTED):
    ax.text(x, y, text, fontsize=size, color=color, ha=ha, va="center", linespacing=1.25,
            bbox=dict(facecolor="white", edgecolor="none", pad=1.5))


def architecture():
    fig, ax = plt.subplots(figsize=(15, 10.5))
    ax.set_xlim(0, 15)
    ax.set_ylim(0, 10.5)
    ax.axis("off")
    ax.text(7.5, 10.35, "Catalog Shield: слои и путь запроса", ha="center", va="top",
            fontsize=16, fontweight="bold", color=INK)

    # Клиенты
    box(ax, 0.1, 6.6, 2.7, 2.9, "Клиенты",
        "браузер (сайт)\nмобильное приложение\n(аттестация App Attest /\nPlay Integrity)\nпоисковые и превью-боты\nпартнёры\nскрейперы", C_EXT)
    # L0
    box(ax, 3.5, 6.6, 3.5, 2.9, "L0 Edge (CDN / WAF)",
        "TLS JA4, отпечаток HTTP/2,\nзаголовки, ASN\nпроверка роботов: IP-списки,\nrDNS + fDNS, Web Bot Auth\nкэш D0; H1 и лимиты страниц —\nлимитер CDN (приближённо);\nT2–T4 по списку отказов\nиз хранилища edge", C_EDGE)
    # L2
    box(ax, 8.2, 6.6, 2.9, 2.9, "L2 Policy",
        "class + risk → T0–T4\nи тир D0 / D1-A /\nD1-F / D2\nкэш решения 60 с\nAPI-шлюз в РК;\nна edge — только\nисполнение решений", C_POL)
    # L3
    box(ax, 12.0, 6.6, 2.9, 2.9, "L3 Тиры данных",
        "SSR-страницы: D0\nAPI каталога: D1-A, D1-F\n(по нажатию, js_ok)\nAPI схем зала: D2s / D2\n(токен 5 мин, удержания)", C_DATA)

    # Очередь
    box(ax, 3.5, 4.3, 3.5, 1.5, "Коннектор очереди",
        "существующий; пики продаж;\nв одном воркере с Shield;\nпроверенные роботы\nидут мимо очереди", "#f7f7f7",
        title_size=11, body_size=9.5)
    # L1 + Redis
    box(ax, 8.2, 3.9, 2.9, 2.1, "L1 Risk Engine (РК)",
        "ключи: сессия, редкий\nотпечаток (< 5 % js_ok, без оплат),\nIP / подсеть; окна 10 с,\n1 мин, 10 мин, 24 ч, 7 дн.\nrisk 0–100, class, reasons[]",
        C_RISK, body_size=9.5)
    box(ax, 8.6, 2.6, 2.1, 0.75, "Redis (РК)", "", "#fff7ea", title_size=10.5)
    # Бэкенд и партнёрский хост
    box(ax, 12.0, 4.6, 2.9, 1.1, "Бэкенд каталога\nи продаж", "", C_EXT, title_size=11)
    box(ax, 12.0, 2.35, 2.9, 1.6, "Партнёрский хост",
        "API / фид; mTLS, OAuth\nили RFC 9421; квоты\nпо договору", C_DATA, title_size=11, body_size=9.5)

    # L4
    box(ax, 0.1, 0.2, 14.8, 1.45, "L4 Наблюдение (РК, вне горячего пути)",
        "журнал решений с причинами; метрики раздела 9 (scrape_share, records_leaked, seo_ok, index_coverage, human_fpr, latency_overhead_p95 …);\n"
        "ловушки, разметка выборок, панели и алерты с автооткатом, контрольная группа, учёт меток",
        C_OBS, body_size=9.5)

    # Основной путь
    arrow(ax, 2.8, 8.6, 3.5, 8.6)
    label(ax, 3.15, 9.0, "HTTPS")
    arrow(ax, 7.0, 8.6, 8.2, 8.6)
    label(ax, 7.6, 9.05, "запрос +\nпризнаки")
    arrow(ax, 11.1, 8.6, 12.0, 8.6)
    label(ax, 11.55, 9.05, "T0–T3\n+ тир")
    arrow(ax, 8.2, 7.2, 7.0, 7.2)
    label(ax, 7.6, 6.85, "T4: 403;\nT3: проверка")
    arrow(ax, 13.45, 6.6, 13.45, 5.7)

    # Очередь: ответвление
    arrow(ax, 4.6, 6.6, 4.6, 5.8, color=MUTED, ls="--")
    label(ax, 5.55, 6.2, "страницы с очередью", size=9)

    # L0 -> L1 асинхронно
    arrow(ax, 6.6, 6.6, 8.2, 5.0, color=MUTED, ls="--")
    label(ax, 7.55, 4.55, "записи о\nзапросах\nасинхронно", size=9)
    # L2 <-> L1 синхронно (API)
    arrow(ax, 9.25, 6.6, 9.25, 6.0)
    arrow(ax, 10.05, 6.0, 10.05, 6.6)
    label(ax, 9.25, 6.3, "API: ≤ 10 мс", ha="right", size=9)
    label(ax, 10.15, 6.3, "risk, class", ha="left", size=9)
    arrow(ax, 9.65, 3.9, 9.65, 3.35)

    # Партнёр: через L0 и L2 на свой хост
    arrow(ax, 11.1, 7.0, 12.0, 3.6, color="#5b4b8a")
    label(ax, 11.5, 3.25, "партнёр:\nподпись\n+ квота", size=9, color="#5b4b8a")

    # В L4
    for x, y in ((5.25, 4.3), (9.65, 2.6), (13.45, 2.35)):
        arrow(ax, x, y, x, 1.65, color=MUTED, ls=":")

    fig.savefig(OUT / "architecture.png", dpi=160, bbox_inches="tight")
    plt.close(fig)


def ladder():
    fig, ax = plt.subplots(figsize=(13, 5.2))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 5.2)
    ax.axis("off")
    # (risk_from, risk_to, display_width, color, title, text)
    bands = [
        (0, 30, 20, "#cfe8d0", "T0", "human\nполный ответ"),
        (30, 60, 19, "#e6f0c2", "T1", "unknown\nответ из кэша,\nлимиты ниже"),
        (60, 75, 18, "#fbe3b4", "T2", "suspected_bot 60–74\nзадержка 0,5–3 с,\nогрублённые данные"),
        (75, 80, 14, "#f7d2a8", "T3", "75–79\nневидимая\nпроверка (PoW, JS)"),
        (80, 85, 13, "#f4b98a", "T3", "80–84 или\nнеудача проверки:\nкапча"),
        (85, 100, 16, "#f1a7a0", "T4", "confirmed_bot\n403 + Retry-After\n15 мин → 1 ч → 24 ч"),
    ]
    x = 0
    ticks = []
    for a, b, w, c, t, d in bands:
        ax.add_patch(Rectangle((x, 1.4), w, 2.6, facecolor=c, edgecolor=INK, linewidth=1))
        ax.text(x + w / 2, 3.6, t, ha="center", va="center", fontsize=15,
                fontweight="bold", color=INK)
        ax.text(x + w / 2, 2.45, d, ha="center", va="center", fontsize=10, color=INK,
                linespacing=1.3)
        ticks.append((x, a))
        x += w
    ticks.append((x, 100))
    for xv, v in ticks:
        ax.text(xv, 1.25, str(v), ha="center", va="top", fontsize=10, color=MUTED)
    ax.text(50, 0.5, "risk 0–100 = максимум по сессии, редкому отпечатку и IP (с потолком); "
            "жёсткий признак сразу даёт T4", ha="center", fontsize=10.5, color=MUTED)
    ax.text(50, 5.0, "Лестница ответов T0–T4", ha="center", va="top", fontsize=14,
            fontweight="bold", color=INK)
    ax.text(50, 4.5, "проверенным поисковым роботам капча, PoW и 403 не отдаются никогда; "
            "партнёры работают в своей квоте", ha="center", va="top", fontsize=10, color=MUTED)
    fig.savefig(OUT / "ladder.png", dpi=160, bbox_inches="tight")
    plt.close(fig)


def data_tiers():
    fig, ax = plt.subplots(figsize=(15, 7.4))
    ax.set_xlim(0, 15)
    ax.set_ylim(0.6, 7.4)
    ax.axis("off")
    ax.text(7.2, 7.3, "Тиры данных и партнёрский фид", ha="center", va="top", fontsize=15,
            fontweight="bold", color=INK)
    rows = [
        ("D0 Публичный", "SSR, кэш CDN,\nschema.org Event / Offer",
         "название, дата, площадка, описание, фото,\n«от X ₸» и статус (такт 15 мин; «распродано» сразу)",
         "все, включая поисковые\nи превью-боты", "#d8ecd6"),
        ("D1-A Срез", "API по нажатию;\nсрез раз в 15 мин",
         "цены по категориям и секторам;\nналичие корзинами: много / есть / мало / нет",
         "анонимная сессия с js_ok;\n30 событий / 24 ч, ≤ 4 обновления\nсобытия в час", "#ece6f6"),
        ("D1-F Свежий", "API; кэш 60–120 с\nсо случайным сдвигом",
         "то же, свежее",
         "аккаунт с телефоном (150 событий\n/ сут, ≤ 12 обновлений в час)\nили активное удержание мест", "#e2d8f2"),
        ("D2s срез /\nD2 реальное время", "API схем зала; токен\n5 мин, всего ≤ 15 мин",
         "схема зала по местам, точные остатки;\nбез удержания — срез D2s раз в 60 с",
         "срез D2s: любая сессия с js_ok\n(10 / ч, 30 / сут; аккаунт 30 / 100);\nреальное время: удержание или аккаунт", "#f6dcdc"),
        ("Партнёрский\nфид", "отдельный хост;\nmTLS, OAuth или RFC 9421",
         "D0 + D1 по договору, задержка по договору",
         "партнёр с договором\nи ключом; квота по договору", "#dfe9f3"),
    ]
    heads = ["Тир", "Канал и свежесть", "Содержание", "Кому и квоты"]
    xs = [0.1, 2.2, 5.0, 9.6]
    ws = [2.1, 2.8, 4.6, 4.3]
    rh = 1.12
    y0 = 6.35
    for x, h in zip(xs, heads):
        ax.text(x + 0.1, y0 + 0.2, h, fontsize=11.5, fontweight="bold", color=INK, va="center")
    for i, (t, ch, cont, who, col) in enumerate(rows):
        yy = y0 - (i + 1) * rh
        for x, w, txt, bold in zip(xs, ws, (t, ch, cont, who), (True, False, False, False)):
            ax.add_patch(Rectangle((x, yy), w - 0.05, rh - 0.06, facecolor=col,
                                   edgecolor="white", linewidth=2))
            ax.text(x + 0.12, yy + (rh - 0.06) / 2, txt, fontsize=10.3, va="center", color=INK,
                    fontweight="bold" if bold else "normal", linespacing=1.3)
    ax.annotate("", xy=(14.15, y0 - 4 * rh + 0.1), xytext=(14.15, y0 - 0.1),
                arrowprops=dict(arrowstyle="-|>", color=MUTED, lw=1.3))
    ax.text(14.3, y0 - 2 * rh, "точность данных\nи цена доступа\nдля бота растут", rotation=90,
            ha="left", va="center", fontsize=10, color=MUTED)
    fig.savefig(OUT / "data_tiers.png", dpi=160, bbox_inches="tight")
    plt.close(fig)


def rollout():
    phases = [
        ("0а. Подготовка, быстрые меры", 0, 2, "#cfd8dc", ""),
        ("0б. Наблюдение и калибровка (shadow)", 2, 3, "#b0bec5", ""),
        ("1. Поисковые системы, ловушки, лимиты", 5, 3, "#c8e6c9", ""),
        ("2. Лестница T1–T4, контрольная группа 20 % (нед. 10–13)", 8, 3, "#ffe0b2", ""),
        ("3а. Тиры данных и удержания: серверные меры", 11, 7, "#e1bee7", ""),
        ("3б. Клиентские изменения: подпись ключом, ID в API приложения, флаг", 18, 6, "#f3e5f5", ""),
        ("Партнёрский API (8–12 недель от договора)", 5, 11, "#dfe9f3", "//"),
        ("4. Сопровождение: ML в режиме shadow, разбор, A/B", 18, 6.4, "#bbdefb", ""),
    ]
    fig, ax = plt.subplots(figsize=(14, 5.2))
    n = len(phases)
    for i, (name, start, dur, col, hatch) in enumerate(phases):
        y = n - 1 - i
        ax.barh(y, dur, left=start, color=col, edgecolor=INK, height=0.62, hatch=hatch or None)
        if start + dur <= 10:
            ax.text(start + dur + 0.2, y, name, va="center", fontsize=10.5, color=INK)
        else:
            ax.text(start - 0.2, y, name, va="center", ha="right", fontsize=10.5, color=INK)
    ax.annotate("", xy=(25.6, 0), xytext=(24.5, 0),
                arrowprops=dict(arrowstyle="-|>", color=INK, lw=1.3))
    ax.text(24.5, -0.55, "постоянно", fontsize=9.5, color=MUTED)
    ax.set_yticks([])
    ax.set_xticks(range(0, 26, 2))
    ax.set_xticklabels([str(v + 1) for v in range(0, 26, 2)])
    ax.set_xlim(0, 26)
    ax.set_ylim(-0.9, n - 0.4)
    ax.axvline(18, color=MUTED, ls="--", lw=1)
    ax.text(18.1, n - 0.6, "основные меры\nпосле 18 недель", fontsize=9.5, color=MUTED, va="top")
    ax.axvline(24, color=MUTED, ls="--", lw=1)
    ax.text(24.1, n - 0.6, "полный объём\nпосле 24 недель", fontsize=9.5, color=MUTED, va="top")
    ax.set_xlabel("неделя от старта (начало недели)", fontsize=10.5)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.set_title("План внедрения: каждая фаза под флагом, с откатом за минуты", fontsize=13,
                 fontweight="bold", color=INK)
    fig.savefig(OUT / "rollout.png", dpi=160, bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    architecture()
    ladder()
    data_tiers()
    rollout()
    for p in sorted(OUT.glob("*.png")):
        print(p, p.stat().st_size)
