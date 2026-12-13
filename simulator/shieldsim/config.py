"""Параметры: пороги проектного документа (не менять), веса признаков (допущения), возможности атакующих."""
from __future__ import annotations

from dataclasses import dataclass, field, replace


@dataclass(frozen=True)
class Thresholds:
    """Значения из проектного документа (классы, лестница, тиры данных: разделы 3, 5, 6). Изменяются только в экспериментах чувствительности."""
    unknown_min: float = 30.0       # риск < 30 -> human (если cs_js)
    suspected_min: float = 60.0     # 60-84 suspected
    t3_min: float = 75.0            # 75-79 -> T3 невидимая проверка
    captcha_min: float = 80.0       # 80-84 или провал невидимой -> управляемая капча
    confirmed_min: float = 85.0     # >= 85 confirmed
    human_limit_pm: int = 60        # страниц событий/мин, human
    human_burst_pm: int = 120       # всплеск, human
    unknown_limit_pm: int = 30      # unknown / suspected
    speed_hard_pages: int = 90      # > 3 стр/с в течение 30 с  => 90 страниц в 30 с
    speed_hard_window: float = 30.0
    seatmap_quota_hour: int = 10    # уникальных сеансов схемы зала/час, анонимная сессия
    seatmap_quota_day: int = 30     # /сутки, анонимная сессия
    account_seat_hour: int = 30     # аккаунт /час
    account_quota_day: int = 100    # аккаунт /сутки
    d1_anon_events_day: int = 30    # уникальных событий D1 за 24 ч, анонимная сессия
    d1_anon_refresh_hour: int = 4   # обновлений одного события в час, анонимная сессия
    d1_account_events_day: int = 150  # аккаунт
    d1a_period: float = 900.0       # период среза D1-A, допущение 15 мин
    d1f_ttl: float = 90.0           # кэш D1-F 60-120 с, берём середину
    d2_token_ttl: float = 300.0     # токен 5 мин
    d2_token_max: float = 900.0     # не дольше 15 мин суммарно
    d2_reissue_gap: float = 60.0    # повторная выдача не чаще 1/60 с
    obs_budget_anon_s: float = 1800.0   # 30 мин/событие/сутки
    obs_budget_acct_s: float = 5400.0   # 90 мин
    d2_batch_s: float = 12.0        # пакеты обновлений 10-15 с без удержания
    d2_slice_s: float = 60.0        # срез раз в 60 с после бюджета
    hold_ttl: float = 600.0         # таймер удержания мест, 10 мин
    hold_anon_active: int = 1       # анонимная сессия: активных удержаний
    hold_anon_day: int = 3          # и в сутки
    hold_acct_active: int = 2       # аккаунт
    hold_acct_day: int = 10
    hold_anon_seat_share: float = 0.10   # доля мест события в анонимных удержаниях не выше (допущение)
    expired_streak_n: int = 2       # истекших без оплаты удержаний подряд -> + к риску
    d1f_account_refresh_hour: int = 12   # D1-F аккаунта: обновлений события в час
    asn_hold_window: float = 21600.0     # окно агрегата неоплаченных удержаний по ASN, 6 ч
    asn_hold_min: int = 40               # минимум истекших удержаний в окне
    asn_hold_unpaid_share: float = 0.7   # доля неоплаченных среди завершённых удержаний
    trust_discount_cap: float = 25.0  # G1-G4 в сумме не больше -25, только Browser+Network
    decision_ttl: float = 60.0      # кэш решений
    ban_steps: tuple = (900.0, 3600.0, 86400.0)   # 15 мин -> 1 ч -> 24 ч
    t2_delay_min: float = 0.5
    t2_delay_max: float = 3.0
    pass_ttl: float = 600.0         # срок действия пройденной проверки (допущение)
    declared_limit_pm: int = 10     # declared_bot_other: лимит (допущение)
    partner_quota_pm: int = 300     # партнёр API: квота «по договору» (допущение)
    widget_quota_pm: int = 3000     # на embed-токен (допущение)

    def shifted(self, delta: float) -> "Thresholds":
        """Сдвиг всех границ риска (для кривой чувствительности)."""
        return replace(self, unknown_min=self.unknown_min + delta, suspected_min=self.suspected_min + delta,
                       t3_min=self.t3_min + delta, confirmed_min=self.confirmed_min + delta)


@dataclass(frozen=True)
class Weights:
    """Очки риска по группам признаков (проектный документ, раздел 4). Все числа — допущения прототипа, не калибровка."""
    base_no_js: float = 35.0        # нет cs_js -> класс unknown по умолчанию
    over_limit: float = 25.0        # > 60 стр/мин на сессию
    over_burst: float = 15.0        # > 120 стр/мин
    fast10: float = 15.0            # > 25 стр / 10 с
    pages600: float = 20.0          # > 250 стр / 10 мин
    regular: float = 20.0           # ровные интервалы (CV < 0.2) при быстром темпе
    cov150: float = 15.0
    cov400: float = 30.0
    cov1000: float = 40.0
    uniform_interest: float = 15.0  # NV6
    seat_minutes: float = 20.0      # NV7
    sync_changes: float = 25.0      # RP2
    expired_streak: float = 20.0    # NV7: 2 истекших без оплаты удержания подряд
    unpaid_asn: float = 15.0        # агрегат неоплаченных удержаний по ASN
    sequential: float = 25.0
    direct_entry: float = 10.0
    no_statics: float = 20.0
    no_js_pages: float = 20.0
    no_inputs: float = 15.0
    seat_ratio: float = 10.0
    no_checkout: float = 10.0
    periodic: float = 30.0          # повторные периодические запросы схем/цен
    lib_tls: float = 30.0
    ua_ja4_mismatch: float = 25.0
    hosting: float = 20.0
    vpn: float = 10.0
    ch_mismatch: float = 10.0
    headless_art: float = 25.0
    rot_ips: float = 35.0
    rot_uas: float = 20.0
    anon_speed: float = 20.0
    bot_share80: float = 35.0
    bot_share60: float = 15.0
    bot_cov300: float = 25.0
    bot_cov1000: float = 40.0
    bad_sig: float = 45.0
    bad_ids: float = 30.0
    ip_rate: float = 25.0
    credit_inputs: float = 10.0
    credit_statics: float = 10.0
    credit_purchase: float = 10.0
    credit_t3: float = 10.0         # G3: недавно пройдена проверка T3


# --- возможности атакующих (явные параметры) ---------------------------------
@dataclass(frozen=True)
class NaiveParams:
    rps: float = 4.0
    passes: int = 3                 # полных обходов за сутки
    tls_impersonate: bool = False
    harvest_ids: bool = False       # False = перебор числовых ID
    calls_prices_api: bool = True
    honeypot_follow_prob: float = 0.0


@dataclass(frozen=True)
class RotatingParams:
    rps: float = 3.0
    passes: int = 3
    tls_impersonate: bool = False   # False = «тот же TLS-стек» (Go/requests)
    residential_ips: bool = False   # False = пул дата-центров
    n_asn: int = 3
    calls_prices_api: bool = True
    honeypot_follow_prob: float = 0.05
    solve_p: float = 0.0


@dataclass(frozen=True)
class HeadlessParams:
    pages_per_min: float = 12.0
    hours: float = 24.0             # окно работы
    passes: float = 1.0             # сколько раз обойти каталог (может остановиться раньше)
    rotate_pages: int = 100         # страниц на сессию/IP до смены
    jitter_cv: float = 0.35         # разброс пауз
    stealth: float = 0.5            # доля запросов без headless-артефактов и несовпадений заголовков
    load_static_prob: float = 0.15  # грузит картинки/шрифты (экономит трафик прокси, если нет)
    fake_input_prob: float = 0.0    # имитация pointer/scroll
    fake_purchase_start: bool = False  # «начинает покупку» чтобы получить D2
    seatmaps_per_session: int = 0   # сколько схем зала пытается снять за сессию
    captcha_solve_p: float = 0.0    # доля решаемых капч (ферма)
    n_asn: int = 3


@dataclass(frozen=True)
class MonitorParams:
    period_s: float = 900.0         # период опроса
    top_k: int = 40                 # сколько популярных событий
    tls_impersonate: bool = True
    executes_js: bool = False
    jitter: float = 0.02            # доля случайного отклонения периода


@dataclass(frozen=True)
class StealthParams:
    """«Стелс-мониторинг цен» по описанию рецензентов: настоящий отпечаток Chrome (массовый), человеческий темп,
    резидентские ASN, N сессий делят каталог, периодический опрос своих событий. Варианты:
    anonymous | accounts (K дешёвых аккаунтов с подтверждённым телефоном) | fake_purchase (ложные начала покупки)."""
    variant: str = "anonymous"
    n_sessions: int = 44            # анонимные сессии (квота D1: 30 событий/сутки -> 44 нужно на 1300)
    n_accounts: int = 9             # для accounts: 150 событий/аккаунт -> 9 на 1300
    period_s: float = 10800.0       # период опроса каждого события (в симуляции 3 ч; цель атакующего задаётся в costmodel)
    jitter: float = 0.5             # доля разброса периода (U(1-j, 1+j))
    inputs_prob: float = 0.6        # доля загрузок со событиями ввода (реальный браузер)
    load_static_prob: float = 0.7
    hold_prob: float = 1.0          # для fake_purchase: пытается ли удержать места перед опросом схемы
    seat_polls_per_event: int = 1
    events_subset: int = 0          # 0 = весь каталог; иначе опрашивает только первые M событий (зонды с частым опросом)
    popular_first: bool = False     # True: берёт самые популярные события (вместо случайных)


@dataclass(frozen=True)
class FarmParams:
    """Ферма удержаний: много сессий (или аккаунтов), каждая удерживает места и не платит (отказ в инвентаре)."""
    n_sessions: int = 150
    n_targets: int = 6              # сколько событий атакуется
    seats: int = 10                 # мест в одном удержании
    target: str = "cheap"           # cheap: популярные события малой вместимости | high_demand: события повышенного спроса
    use_accounts: bool = False      # аккаунты с подтверждённым телефоном вместо анонимных сессий
    slots: int = 1                  # одновременных удержаний на сессию/аккаунт (лимит аккаунта 2)


@dataclass(frozen=True)
class DistParams:
    n_sessions: int = 100
    pages_per_min: float = 4.0      # на сессию
    stealth: float = 0.3
    fake_input_prob: float = 0.0
    load_static_prob: float = 0.2
    residential: bool = False       # False = хостинг, 4 подсети
    token_share_prob: float = 0.2   # доля запросов схем зала с чужим токеном
    seatmap_tries: int = 3          # попыток снять схему зала за сессию


@dataclass(frozen=True)
class SimConfig:
    seed: int = 20261213
    n_events: int = 1300            # активный каталог 1300 событий (допущение документа)
    scale: float = 1.0              # масштаб людей и партнёров
    thresholds: Thresholds = field(default_factory=Thresholds)
    weights: Weights = field(default_factory=Weights)
    ip_limit_pm: int = 120          # наивный базовый лимит по IP (запросов к каталогу/мин)
    naive: NaiveParams = field(default_factory=NaiveParams)
    rotating: RotatingParams = field(default_factory=RotatingParams)
    rotating_imp: RotatingParams = field(default_factory=lambda: RotatingParams(
        tls_impersonate=True, residential_ips=True, n_asn=3, rps=2.0, passes=2))
    headless: HeadlessParams = field(default_factory=HeadlessParams)
    monitor: MonitorParams = field(default_factory=MonitorParams)
    dist: DistParams = field(default_factory=DistParams)
    stealth: StealthParams = field(default_factory=StealthParams)
    farm: FarmParams = field(default_factory=FarmParams)
    legacy_registry: dict = field(default_factory=lambda: {"legacy1": 2400})   # partner -> суточная квота
    high_demand_top: int = 65       # число событий «повышенного спроса» (самые популярные)
    include: tuple = ()             # пусто = все типы клиентов; иначе имена типов
    n_desktop: int = 1000
    n_mobile: int = 1200
    n_power: int = 40
    n_widget: int = 1200
    n_h3: int = 60                  # люди, переключающиеся HTTP/2 -> HTTP/3 внутри сессии
    n_newrel: int = 80              # люди с новым релизом браузера (редкий отпечаток)

    def with_(self, **kw) -> "SimConfig":
        return replace(self, **kw)
