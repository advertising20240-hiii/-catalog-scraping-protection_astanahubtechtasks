"""Базовые типы симулятора: запрос, исход, таблицы ASN и отпечатков.

Всё синтетическое: имена ASN и отпечатков условные, не измерены на трафике Ticketon.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

DAY = 86400.0

# --- ASN (синтетические метки) -> тип сети (слой L0) -------------------
ASN_TYPE = {
    "AS-RES-1": "residential", "AS-RES-2": "residential", "AS-RES-3": "residential",
    "AS-MOB-1": "mobile", "AS-MOB-2": "mobile", "AS-MOB-3": "mobile",   # CGNAT
    "AS-VPN-1": "vpn",
    "AS-HOST-1": "hosting", "AS-HOST-2": "hosting", "AS-HOST-3": "hosting", "AS-HOST-4": "hosting",
    "AS-SEARCH-G": "search", "AS-SEARCH-Y": "search",
    "AS-PARTNER-1": "hosting", "AS-PARTNER-2": "hosting", "AS-PARTNER-3": "hosting",
    "AS-PARTNER-4": "hosting", "AS-PARTNER-5": "hosting",
}

# --- семейства TLS-отпечатков (JA4-метки) ------------------------------------
JA4_FAMILY = {
    "chrome_win": "chrome", "chrome_android": "chrome", "safari_ios": "safari",
    "firefox_win": "firefox", "python_requests": "library", "go_http": "library",
    "curl": "library", "node_fetch": "library", "googlebot": "bot", "yandexbot": "bot",
    "chrome_impersonated": "chrome",   # curl_cffi-подобная имперсонация Chrome
    "chrome_win_h3": "chrome",         # тот же браузер по HTTP/3 (QUIC): другой JA4, то же семейство
}
LIBRARY_JA4 = {k for k, v in JA4_FAMILY.items() if v == "library"}

SEARCH_BOTS = {"googlebot", "yandexbot", "bingbot"}

CATALOG_PATHS = {"list", "event", "prices", "seatmap", "honeypot"}


def ua_family(ua: str) -> str:
    """Что UA заявляет о клиенте (для проверки UA vs JA4)."""
    if "Googlebot" in ua:
        return "googlebot"
    if "YandexBot" in ua:
        return "yandexbot"
    low = ua.lower()
    if low.startswith(("python-requests", "go-http", "curl/", "node")):
        return "library"
    if "Chrome/" in ua or "CriOS" in ua:
        return "chrome"
    if "Firefox/" in ua:
        return "firefox"
    if "Safari/" in ua:
        return "safari"
    return "other"


@dataclass(slots=True)
class Request:
    t: float
    agent: str                      # id конкретного типа клиента (человека, клиента)
    kind: str                       # тип типа клиента
    group: str                      # истинная группа: human|search|partner|declared|bot
    ip: str
    asn: str
    ua: str
    ja4: str
    h2: str = "h2_default"
    hdr: str = "hdr_default"
    sid: Optional[str] = None       # cookie cs_sid (None = без cookie)
    path: str = "event"             # list|event|prices|seatmap|hold|pay|best|robots|honeypot|partner_api|widget
    event: Optional[int] = None
    opaque_ok: bool = True          # False = перебор числового ID вместо непрозрачного
    js_ok: bool = False             # cs_js (прошёл невидимую JS-проверку)
    statics: int = 0                # число статических ресурсов, подгруженных страницей
    inputs: int = 0                 # события pointer/scroll/focus
    referer_catalog: bool = True
    purchase: bool = False          # сессия начала покупку (выбор билетов)
    account: Optional[str] = None   # авторизованный аккаунт
    claim: Optional[str] = None     # googlebot|yandexbot|bingbot|other_bot
    rdns_ok: bool = False           # проверка rDNS+fDNS / список IP пройдена (L0)
    sig: Optional[str] = None       # valid|invalid|embed_ok|embed_bad
    partner: Optional[str] = None
    token: Optional[str] = None     # own|foreign|None — токен схемы зала
    ch_mismatch: bool = False       # Client Hints не совпадают с UA
    headless_art: bool = False      # headless-артефакт, пойманный JS
    over_quota: bool = False        # истина для partner_ok: запрос сверх договорной квоты
    solve_p: float = 0.0            # вероятность решить капчу, если покажут
    verified_phone: bool = False    # аккаунт с подтверждённым телефоном
    seats: int = 2                  # path=hold: сколько мест запрошено
    hold_for: float = 600.0         # path=hold: сколько секунд держатель реально держит места (истина симулятора)
    pays: bool = True               # path=hold: завершит ли держатель оплату (истина симулятора)
    pop_key: Optional[str] = None   # ключ, хранимый в браузере (proof-of-possession); привязка токена D2
    rdns_domain: Optional[str] = None   # домен, подтверждённый rDNS+fDNS; None = не указан
    ip_listed: bool = False         # IP из официального JSON-списка поисковика


@dataclass(slots=True)
class Outcome:
    status: int = 200
    tier: str = "none"              # none|D0|D1A|D1F|D1c|D2|D2s|FULL|FEED
    cls: str = "unknown"
    risk: float = 0.0
    level: str = "T0"
    challenged: bool = False        # уровень T3 (невидимая проверка или капча)
    captcha: bool = False           # показана управляемая капча
    delay: float = 0.0              # искусственная задержка T2, сек
    cached: bool = False            # решение взято из кэша 60 с
    limited: bool = False           # 429 по лимиту/квоте
    data_t: Optional[float] = None  # момент, на который актуальны отданные цены/остатки
    login_offer: bool = False       # сверх квоты: отдан более низкий тир и предложено войти
    hold: str = ""                  # path=hold: granted | denied_<причина>
    seats: int = 0                  # мест в выданном удержании
    locked_s: float = 0.0           # сколько секунд места были заблокированы (для оценки отказа в инвентаре)
    reasons: tuple = ()


# EXACT: точные цены/остатки (срезы D1-A и D2s тоже точные, но старые); PRECISE: свежие (D1-F, D2 в реальном времени, без защиты)
EXACT_TIERS = {"D1A", "D1F", "D2", "D2s", "FULL"}
PRECISE_TIERS = {"D1F", "D2", "FULL"}
SNAPSHOT_TIERS = {"D1A", "D2s"}
DATA_TIERS = EXACT_TIERS | {"D1c"}
