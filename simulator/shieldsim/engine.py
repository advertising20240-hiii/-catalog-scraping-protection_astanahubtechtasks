"""Catalog Shield: L0 признаки -> L1 риск (3 ключа, окна) -> L2 лестница T0-T4 -> L3 тиры D0, D1-A, D1-F, D2, D2s.

Соответствие проектному документу: см. README (таблица раздел -> модуль). Режим enforce=False =
shadow: считает класс/риск, но отдаёт всё (используется для baseline и IP-limit как «теневая» классификация).
"""
from __future__ import annotations

import random
from bisect import bisect_right
from collections import Counter, deque
from dataclasses import dataclass, field
from math import floor

from .config import Thresholds, Weights
from .model import (ASN_TYPE, JA4_FAMILY, LIBRARY_JA4, Outcome, Request, SEARCH_BOTS, ua_family)
from .signals import REASON_ID

# Заголовочные наборы реальных браузеров (популяционный «белый» список L0): кластер с таким набором
# делят миллионы людей, его целиком не блокируем — решения по сессии.
KNOWN_BROWSER_HDR = {"hdr_chrome", "hdr_chrome_m", "hdr_safari", "hdr_firefox"}
CATALOG_PAGES = ("event",)
DATA_PATHS = ("event", "prices", "seatmap")
DAY_S = 86400.0

# домены rDNS+fDNS, которым доверяем. googleusercontent.com сюда НЕ входит (user-triggered fetchers).
TRUSTED_RDNS = {"googlebot": {"googlebot.com", "google.com"}, "yandexbot": {"yandex.ru", "yandex.net", "yandex.com"},
                "bingbot": {"search.msn.com"}}


def verified_search(r: Request) -> bool:
    """проверенный поисковик = rDNS+fDNS на доверенный домен ИЛИ IP из официального списка.
    rdns_domain=None при rdns_ok=True трактуется как доверенный домен (обратная совместимость фикстур)."""
    if r.claim not in SEARCH_BOTS:
        return False
    if r.ip_listed:
        return True
    if not r.rdns_ok:
        return False
    return r.rdns_domain is None or r.rdns_domain in TRUSTED_RDNS.get(r.claim, set())


def user_triggered_fetch(r: Request) -> bool:
    """Проверка прошла, но домен не доверенный (напр. googleusercontent.com): не поисковик, не подделка."""
    return r.claim in SEARCH_BOTS and r.rdns_ok and not r.ip_listed and not verified_search(r)


@dataclass
class Knowledge:
    """Что платформа знает о каталоге сама (не из запроса): популярность, спрос, изменения, реестр интеграций."""
    unpopular: frozenset = frozenset()
    high_demand: frozenset = frozenset()
    changes: dict = field(default_factory=dict)
    legacy: dict = field(default_factory=dict)      # реестр интеграций: partner -> суточная квота
    capacity: dict = field(default_factory=dict)    # событие -> число мест (для лимита анонимных удержаний)


class WinCounter:
    """Скользящие счётчики 10 с / 30 с / 1 мин / 10 мин по монотонному времени."""
    __slots__ = ("ts", "p10", "p30", "p60", "p600")

    def __init__(self):
        self.ts: list[float] = []
        self.p10 = self.p30 = self.p60 = self.p600 = 0

    def add(self, t: float) -> None:
        self.ts.append(t)

    def counts(self, t: float):
        ts, n = self.ts, len(self.ts)
        p = self.p10
        lim = t - 10.0
        while p < n and ts[p] < lim:
            p += 1
        self.p10 = p
        p = self.p30
        lim = t - 30.0
        while p < n and ts[p] < lim:
            p += 1
        self.p30 = p
        p = self.p60
        lim = t - 60.0
        while p < n and ts[p] < lim:
            p += 1
        self.p60 = p
        p = self.p600
        lim = t - 600.0
        while p < n and ts[p] < lim:
            p += 1
        self.p600 = p
        return n - self.p10, n - self.p30, n - self.p60, n - self.p600


class SessionState:
    __slots__ = ("pages", "api", "last_t", "gaps", "events", "n_pages", "n_req", "direct", "statics", "inputs",
                 "js", "purchase", "n_seat", "seq", "last_ev", "rep", "periodic", "pass_until",
                 "bad_ids", "d1_total", "d1_unpop", "d1_sync", "seat_events", "seat_s", "holds")

    def __init__(self):
        self.pages = WinCounter()
        self.api = WinCounter()
        self.last_t = None
        self.gaps = deque(maxlen=20)
        self.events = set()
        self.n_pages = self.n_req = self.direct = self.statics = self.inputs = self.n_seat = self.bad_ids = 0
        self.d1_total = self.d1_unpop = self.d1_sync = self.holds = 0
        self.seat_s = 0.0                     # секунд просмотра схем без удержания (NV7)
        self.js = self.purchase = False
        self.seq = deque(maxlen=15)
        self.last_ev = None
        self.rep: dict[int, list] = {}
        self.periodic = set()
        self.pass_until = -1.0
        self.seat_events = set()


class Quota:
    """Квоты и состояние D1/D2/удержаний для субъекта: аккаунт (если вошёл) или анонимная сессия."""
    __slots__ = ("d1", "d1ref", "seat_h", "seat_d", "tok", "obs", "obs_last", "d1_clean", "d1f", "d1fref",
                 "holds", "hold_d", "exp_streak", "exp_total", "paid_total")

    def __init__(self):
        self.d1: dict[int, float] = {}
        self.d1ref: dict[int, deque] = {}
        self.d1f: dict[int, float] = {}       # D1-F аккаунта: событие -> последний доступ
        self.d1fref: dict[int, deque] = {}
        self.holds: list = []                 # активные удержания [событие, старт, истекает, мест, состояние, asn, кластер, редкий]
        self.hold_d = deque()
        self.exp_streak = self.exp_total = self.paid_total = 0
        self.seat_h = deque()
        self.seat_d = deque()
        self.tok: dict[int, list] = {}        # событие -> [старт, истекает, последняя выдача]
        self.obs: dict[int, float] = {}       # событие -> секунд наблюдения без удержания
        self.obs_last: dict[int, float] = {}
        self.d1_clean = -1e9


class ClusterState:
    __slots__ = ("win", "anon", "recent", "ipc", "uac", "bl", "bl_sum", "bl_sessions", "bl_events", "badids", "humans",
                 "js_sids", "payments")

    def __init__(self):
        self.win = WinCounter()
        self.anon = WinCounter()
        self.recent = deque()
        self.ipc = Counter()
        self.uac = Counter()
        self.bl = deque()
        self.bl_sum = 0
        self.bl_sessions = set()
        self.bl_events = set()
        self.badids = WinCounter()
        self.humans = set()   # подтверждённые люди-сессии в кластере (кластер «смешанный»)
        self.js_sids = set()  # сессии с cs_js в кластере; вместе с оплатами определяют, редкий ли отпечаток
        self.payments = 0

    @property
    def rare(self) -> bool:
        """Редкий отпечаток: нет сессий с cs_js и нет оплат. Только такой кластер может быть ключом лимитов/T4."""
        return not self.js_sids and not self.payments


class IPState:
    __slots__ = ("win",)

    def __init__(self):
        self.win = WinCounter()


class Decision:
    __slots__ = ("cls", "risk", "level", "delay", "hard", "reasons", "exp")

    def __init__(self, cls, risk, level, delay=0.0, hard=None, reasons=(), exp=0.0):
        self.cls, self.risk, self.level, self.delay, self.hard, self.reasons, self.exp = cls, risk, level, delay, hard, reasons, exp


def _pass_quota(times: deque, t: float, window: float, limit: int) -> bool:
    while times and times[0] <= t - window:
        times.popleft()
    return len(times) < limit


def snapshot_time(e: int, t: float, period: float) -> float:
    """Момент среза данных для события e в момент запроса t. Фаза среза у каждого события своя и выведена из ID,
    то есть НЕ привязана к моментам изменения цен."""
    phase = ((e * 7919 + 13) % 997) / 997.0 * period
    return floor((t - phase) / period) * period + phase


class Shield:
    def __init__(self, th: Thresholds | None = None, w: Weights | None = None, enforce: bool = True, seed: int = 1,
                 know: Knowledge | None = None):
        self.th = th or Thresholds()
        self.w = w or Weights()
        self.enforce = enforce
        self.know = know or Knowledge()
        self.sess: dict[str, SessionState] = {}
        self.clus: dict[tuple, ClusterState] = {}
        self.ips: dict[str, IPState] = {}
        self.quota: dict[tuple, Quota] = {}
        self.cache: dict = {}
        self.bans: dict = {}            # key -> [until, n_bans]
        self.passes: dict = {}
        self.partner_win: dict[str, WinCounter] = {}
        self.declared_win: dict[str, WinCounter] = {}
        self.legacy_n: dict = {}
        self.evmon: dict[int, list] = {}   # событие -> [запросы D1, просмотры карточки, завершённые оплаты, {сессии D1}]
        self.anon_held: dict[int, list] = {}   # событие -> анонимные удержания (для лимита доли мест)
        self.agg_holds: dict = {}          # ключ (ASN или редкий кластер) -> [очередь (t, оплачено), истекших, оплаченных]
        self.rng = random.Random(seed)
        self.overload = False           # при перегрузке: Google/Bing 503, Yandex 429, Retry-After; не 403
        self.stats = Counter()

    # ------------------------------------------------------------------ helpers
    def trusted(self, S: SessionState | None) -> bool:
        return bool(S and S.js and S.inputs >= 2 and S.n_pages >= 3)

    def ban_active(self, key, t) -> bool:
        b = self.bans.get(key)
        return bool(b and t < b[0])

    def ban(self, key, t) -> float:
        """T4: 15 мин -> 1 ч -> 24 ч. Новый бан только после истечения предыдущего."""
        b = self.bans.get(key)
        if b and t < b[0]:
            return b[0]
        n = b[1] if b else 0
        dur = self.th.ban_steps[min(n, len(self.th.ban_steps) - 1)]
        self.bans[key] = [t + dur, n + 1]
        return t + dur

    @staticmethod
    def _qkey(r: Request):
        return ("a", r.account) if r.account else (("s", r.sid) if r.sid else ("i", r.ip))

    def _quota(self, r: Request) -> Quota:
        key = self._qkey(r)
        Q = self.quota.get(key)
        if Q is None:
            Q = self.quota[key] = Quota()
        return Q

    # ------------------------------------------------------------------ удержания мест
    def _agg_add(self, key, t: float, paid: bool) -> None:
        a = self.agg_holds.get(key)
        if a is None:
            a = self.agg_holds[key] = [deque(), 0, 0]
        a[0].append((t, paid))
        a[2 if paid else 1] += 1

    def _agg_flag(self, key, t: float) -> bool:
        """Агрегат по ASN/редкому кластеру: много истекших без оплаты и почти нет оплат за окно."""
        a = self.agg_holds.get(key)
        if a is None:
            return False
        dq = a[0]
        while dq and dq[0][0] < t - self.th.asn_hold_window:
            _, paid = dq.popleft()
            a[2 if paid else 1] -= 1
        done = a[1] + a[2]
        return a[1] >= self.th.asn_hold_min and a[1] / done >= self.th.asn_hold_unpaid_share

    def _sweep(self, Q: Quota, t: float) -> None:
        """Удержания, истекшие без оплаты: серия подряд растёт, агрегируется по ASN и редкому кластеру."""
        if not Q.holds:
            return
        live = []
        for h in Q.holds:
            if h[4] == 0 and h[2] <= t:
                h[4] = 2
                Q.exp_streak += 1
                Q.exp_total += 1
                self.stats["hold_expired_unpaid"] += 1
                self._agg_add(("asn", h[5]), h[2], False)
                if h[7]:
                    self._agg_add(("c", h[6]), h[2], False)
            elif h[4] == 0:
                live.append(h)
        Q.holds = live

    @staticmethod
    def _has_hold(Q, e, t: float) -> bool:
        if Q is None or e is None:
            return False
        for h in Q.holds:
            if h[0] == e and h[4] == 0 and h[2] > t:
                return True
        return False

    # ------------------------------------------------------------------ state updates
    def _update(self, r: Request, t: float):
        ck = (r.ja4, r.h2, r.hdr, r.asn)
        C = self.clus.get(ck)
        if C is None:
            C = self.clus[ck] = ClusterState()
        I = self.ips.get(r.ip)
        if I is None:
            I = self.ips[r.ip] = IPState()
        S = None
        if r.sid is not None:
            S = self.sess.get(r.sid)
            if S is None:
                S = self.sess[r.sid] = SessionState()
        # IP / кластер
        I.win.add(t)
        C.win.add(t)
        anon = r.sid is None
        if anon:
            C.anon.add(t)
            C.recent.append((t, r.ip, r.ua))
            C.ipc[r.ip] += 1
            C.uac[r.ua] += 1
        while C.recent and C.recent[0][0] < t - 600:
            _, ip0, ua0 = C.recent.popleft()
            C.ipc[ip0] -= 1
            if not C.ipc[ip0]:
                del C.ipc[ip0]
            C.uac[ua0] -= 1
            if not C.uac[ua0]:
                del C.uac[ua0]
        bot_like = not (r.js_ok and r.inputs > 0)
        C.bl.append((t, bot_like))
        C.bl_sum += bot_like
        while C.bl and C.bl[0][0] < t - 600:
            _, f0 = C.bl.popleft()
            C.bl_sum -= f0
        if bot_like and r.path in DATA_PATHS:
            if r.sid:
                C.bl_sessions.add(r.sid)
            if r.event is not None:
                C.bl_events.add(r.event)
        if not r.opaque_ok:
            C.badids.add(t)
        if r.js_ok and r.sid:
            C.js_sids.add(r.sid)
        Q0 = self.quota.get(self._qkey(r))
        if Q0 is not None and Q0.holds:
            self._sweep(Q0, t)
        # по-событийный монитор: запросы D1 / просмотры / завершённые оплаты (знаменатель по оплатам, не по началу покупки)
        if r.event is not None and r.opaque_ok:
            em = self.evmon.get(r.event)
            if em is None:
                em = self.evmon[r.event] = [0, 0, 0, Counter()]
            if r.path == "prices":
                em[0] += 1
                em[3][r.sid or r.ip] += 1
            elif r.path == "event" and r.js_ok and r.inputs:
                em[1] += 1
            elif r.path == "pay":
                em[2] += 1
        # сессия
        if S is not None:
            S.n_req += 1
            S.js = S.js or r.js_ok
            S.statics += r.statics
            S.inputs += 1 if r.inputs else 0
            if not r.opaque_ok:
                S.bad_ids += 1
            if r.path == "event":
                if S.last_t is not None:
                    S.gaps.append(t - S.last_t)
                S.last_t = t
                S.pages.add(t)
                S.n_pages += 1
                S.direct += 0 if r.referer_catalog else 1
                if r.event is not None:
                    if S.last_ev is not None:
                        S.seq.append(r.event - S.last_ev == 1)
                    S.last_ev = r.event
                    S.events.add(r.event)
            elif r.path in ("prices", "seatmap"):
                S.api.add(t)
                if r.path == "seatmap" and r.event is not None:
                    S.n_seat += 1
                    S.seat_events.add(r.event)
                if r.path == "prices" and r.event is not None:
                    S.d1_total += 1
                    if r.event in self.know.unpopular:
                        S.d1_unpop += 1
                    ch = self.know.changes.get(r.event)
                    if ch:                                   # RP2: запрос в течение 120 с после изменения
                        i = bisect_right(ch, t) - 1
                        if i >= 0 and t - ch[i] <= 120.0:
                            S.d1_sync += 1
                if r.event is not None:
                    S.events.add(r.event)
                    lst = S.rep.setdefault(r.event, [])
                    lst.append(t)
                    if len(lst) >= 5:
                        g = [lst[i + 1] - lst[i] for i in range(len(lst) - 5, len(lst) - 1)]
                        m = sum(g) / 4.0
                        if m > 60 and (max(g) - min(g)) / m < 0.25:
                            S.periodic.add(r.event)
            if S.js and S.inputs >= 2 and S.n_pages >= 3:
                C.humans.add(r.sid)
        return S, C, I

    # ------------------------------------------------------------------ scoring
    def score(self, r: Request, S, C: ClusterState, I: IPState, t: float):
        """Риск 0-100. Очки по группам; скидки доверия G1-G4 <= 25 и только из групп Браузер и Сеть."""
        w = self.w
        pts = 0.0
        gb = 0.0                                  # очки группы «Браузер»
        gn = 0.0                                  # очки группы «Сеть»
        reasons = []
        js_seen = S.js if S is not None else r.js_ok
        if not js_seen:
            pts += w.base_no_js
            gb += w.base_no_js
            reasons.append("no_cs_js")
        # --- сеть и отпечатки (кластер)
        fam_j = JA4_FAMILY.get(r.ja4, "other")
        fam_u = ua_family(r.ua)
        if r.ja4 in LIBRARY_JA4:
            pts += w.lib_tls
            gb += w.lib_tls
            reasons.append("library_tls")
        if fam_u in ("chrome", "safari", "firefox") and r.ja4 in JA4_FAMILY and fam_j != fam_u:
            # противоречие считается только для известного JA4; неизвестный (новый релиз) мягким признаком не является
            pts += w.ua_ja4_mismatch
            gb += w.ua_ja4_mismatch
            reasons.append("ua_ja4_mismatch")
        nt = ASN_TYPE.get(r.asn, "residential")
        if nt == "hosting":
            pts += w.hosting
            gn += w.hosting
            reasons.append("hosting_asn")
        elif nt == "vpn":
            pts += w.vpn
            gn += w.vpn
            reasons.append("vpn_proxy")
        if r.ch_mismatch:
            pts += w.ch_mismatch
            gb += w.ch_mismatch
            reasons.append("client_hints_mismatch")
        if r.headless_art:
            pts += w.headless_art
            gb += w.headless_art
            reasons.append("headless_artifact")
        if r.sig in ("invalid", "embed_bad"):
            pts += w.bad_sig
            reasons.append("bad_signature")
        # --- ротация (много IP / UA на один отпечаток, без cookie)
        tot10 = C.win.counts(t)[3]
        if tot10 >= 10 and len(C.recent) / tot10 >= 0.5:
            if len(C.ipc) >= 15:
                pts += w.rot_ips
                gn += w.rot_ips
                reasons.append("many_ips_per_fingerprint")
            if len(C.uac) >= 8:
                pts += w.rot_uas
                gn += w.rot_uas
                reasons.append("many_uas_per_fingerprint")
            if C.anon.counts(t)[2] > self.th.unknown_limit_pm:
                pts += w.anon_speed
                gb += w.anon_speed
                reasons.append("anon_stream_fast")
        cb = 0.0                                  # поведенческие очки кластера
        if len(C.bl) >= 30:
            share = C.bl_sum / len(C.bl)
            if share >= 0.8 and (len(C.bl_sessions) >= 5 or len(C.recent) >= 20):
                cb += w.bot_share80
                reasons.append("cluster_no_browser_behavior")
            elif share >= 0.6:
                cb += w.bot_share60
        nbe = len(C.bl_events)
        if nbe >= 1000:
            cb += w.bot_cov1000
            reasons.append("cluster_coverage_1000")
        elif nbe >= 300 and len(C.bl) >= 30 and C.bl_sum / len(C.bl) >= 0.6:
            cb += w.bot_cov300
            reasons.append("cluster_coverage_300")
        if cb:
            if self.trusted(S):
                cb = 0.0                          # у сессии собственные признаки человека
            elif r.hdr in KNOWN_BROWSER_HDR and fam_j in ("chrome", "safari", "firefox"):
                cb *= 0.4                         # отпечаток делят миллионы людей: слабая улика, решения по сессии
        pts += cb
        if C.badids.counts(t)[2] >= 5:
            pts += w.bad_ids
            reasons.append("id_enumeration")
        # --- IP (CGNAT-IP по объёму не штрафуем: за ним много людей)
        if nt not in ("mobile", "search"):
            if I.win.counts(t)[2] > 120:
                pts += w.ip_rate
                reasons.append("ip_rate_high")
        # --- сессия
        if S is not None:
            c10, c30, c60, c600 = S.pages.counts(t)
            if c60 > self.th.human_limit_pm:
                pts += w.over_limit
                reasons.append("rate_over_limit")
                if c60 > self.th.human_burst_pm:
                    pts += w.over_burst
            if c10 > 25:
                pts += w.fast10
                reasons.append("fast_10s")
            if c600 > 250:
                pts += w.pages600
                reasons.append("pages_10min")
            if len(S.gaps) >= 15:
                g = S.gaps
                m = sum(g) / len(g)
                if m < 8:
                    var = sum((x - m) ** 2 for x in g) / len(g)
                    if m > 0 and (var ** 0.5) / m < 0.2:
                        pts += w.regular
                        reasons.append("regular_intervals")
            u = len(S.events)
            if u >= 1000:
                pts += w.cov1000
                reasons.append("coverage_1000")
            elif u >= 400:
                pts += w.cov400
                reasons.append("coverage_400")
            elif u >= 150:
                pts += w.cov150
                reasons.append("coverage_150")
            if len(S.seq) >= 12 and sum(S.seq) / len(S.seq) >= 0.6:
                pts += w.sequential
                reasons.append("sequential_ids")
            n = S.n_pages
            if n >= 10 and S.direct / n >= 0.9:
                pts += w.direct_entry
                reasons.append("direct_entry")
            if n >= 5 and S.statics / n < 1.0:
                pts += w.no_statics
                gb += w.no_statics
                reasons.append("no_static_assets")
            if n >= 3 and not S.js:
                pts += w.no_js_pages
                gb += w.no_js_pages
                reasons.append("no_js_exec")
            if n >= 10 and S.inputs == 0:
                pts += w.no_inputs
                gb += w.no_inputs
                reasons.append("no_input_events")
            if n >= 10 and len(S.seat_events) / n > 0.5:
                pts += w.seat_ratio
                reasons.append("seat_ratio")
            if n >= 40 and not S.purchase:
                pts += w.no_checkout
                reasons.append("no_checkout")
            if S.d1_total >= 15 and self.know.unpopular and S.d1_unpop / S.d1_total >= 0.45:
                pts += w.uniform_interest             # NV6: люди смотрят в основном популярное, бот равномерно
                reasons.append("uniform_interest")
            if S.seat_s / 60.0 >= 20.0 and not S.purchase:
                pts += w.seat_minutes                 # NV7: минуты схем зала без покупки
                reasons.append("seat_minutes_per_purchase")
            Q = self.quota.get(self._qkey(r))
            if Q is not None and Q.exp_total:
                if Q.exp_streak >= self.th.expired_streak_n:
                    pts += w.expired_streak           # NV7: удержания, истекшие без оплаты, подряд
                    reasons.append("expired_holds_streak")
                if not Q.paid_total and nt not in ("mobile", "search") and (
                        self._agg_flag(("asn", r.asn), t) or (not C.js_sids and self._agg_flag(("c", (r.ja4, r.h2, r.hdr, r.asn)), t))):
                    pts += w.unpaid_asn               # агрегат по ASN / редкому кластеру
                    reasons.append("unpaid_holds_aggregate")
            if S.d1_total >= 8 and S.d1_sync / S.d1_total >= 0.5:
                pts += w.sync_changes                 # RP2
                reasons.append("sync_with_changes")
            if len(S.periodic) >= 5:
                pts += w.periodic                     # RP1
                reasons.append("periodic_repeats")
            if S.bad_ids >= 5:
                pts += w.bad_ids
            if S.js:
                cr = 0.0
                if S.inputs >= 2:
                    cr += w.credit_inputs             # G1
                if S.n_pages >= 2 and S.statics / S.n_pages >= 2:
                    cr += w.credit_statics            # G1
                if S.purchase:
                    cr += w.credit_purchase           # G2
                if self.passes.get(("s", r.sid), -1) > t:
                    cr += w.credit_t3                 # G3
                # суммарно не больше cap и не больше очков групп Браузер+Сеть; объём/паттерн не уменьшаются
                pts -= min(cr, self.th.trust_discount_cap, gb + gn)
        for rs in reasons:
            sid = REASON_ID.get(rs)
            if sid:
                self.stats["sig_" + sid] += 1
        return max(0.0, min(100.0, pts)), reasons

    def classify(self, risk: float, js: bool) -> str:
        th = self.th
        if risk >= th.confirmed_min:
            return "confirmed_bot"
        if risk >= th.suspected_min:
            return "suspected_bot"
        if risk >= th.unknown_min or not js:
            return "unknown"
        return "human"

    # ------------------------------------------------------------------ main entry
    def handle(self, r: Request) -> Outcome:
        t = r.t
        th = self.th
        if r.path == "robots":
            return Outcome(200, "D0", "robots", 0, "T0")
        # 1. проверенный поисковик: класс по проверке L0, без счётчиков и капчи
        if verified_search(r):
            if self.overload:
                code = 429 if r.claim == "yandexbot" else 503   # Yandex: 429, Retry-After им игнорируется
                return Outcome(code, "none", "verified_search", 0, "T0", reasons=("overload_retry_after",))
            return Outcome(200, "D0", "verified_search", 0, "T0")
        if user_triggered_fetch(r):
            return self._declared(r)                           # googleusercontent.com и т.п.: D0, лимит
        # 2. партнёр (подпись / embed-токен); переходный partner_legacy по реестру
        if r.sig in ("valid", "embed_ok") and r.partner:
            return self._partner(r)
        if r.sig == "legacy" and r.partner in self.know.legacy:
            return self._legacy(r)
        S, C, I = self._update(r, t)
        # 3. поддельный поисковик: жёсткий признак
        hard = None
        if r.claim in SEARCH_BOTS and not r.rdns_ok and not r.ip_listed:
            hard = "fake_search_ua"
        elif r.path == "honeypot":
            hard = "honeypot_hit"
        elif r.path == "seatmap" and r.token == "foreign":
            hard = "token_other_session"
        elif (S is not None and S.pages.counts(t)[1] > th.speed_hard_pages) or \
                (S is None and r.path == "event" and C.anon.counts(t)[1] > th.speed_hard_pages):
            hard = "impossible_speed"
        # 4. заявленный бот (не поисковик)
        if r.claim == "other_bot" and hard is None:
            return self._declared(r)
        # 5. активный бан (сессия или кластер; кластерный бан не касается подтверждённых людей-сессий)
        ck = (r.ja4, r.h2, r.hdr, r.asn)
        if self.enforce and hard is None:
            if r.sid is not None and self.ban_active(("s", r.sid), t):
                return Outcome(403, "none", "confirmed_bot", 100, "T4", reasons=("ban_active",))
            if self.ban_active(("c", ck), t) and not self.trusted(S):
                return Outcome(403, "none", "confirmed_bot", 100, "T4", reasons=("ban_active_cluster",))
            if r.sid is None and self.ban_active(("a", ck, r.ip), t):
                return Outcome(403, "none", "confirmed_bot", 100, "T4", reasons=("ban_active_ip_cluster",))
        # 6. решение (кэш 60 с на сессию/кластер)
        dk = ("s", r.sid) if r.sid is not None else ("a", ck, r.ip)
        d = self.cache.get(dk)
        cached = False
        if hard is None and d is not None and d.exp > t:
            cached = True
        else:
            if hard:
                d = Decision("confirmed_bot", 100.0, "T4", hard=hard, reasons=(hard,), exp=t)
            else:
                risk, reasons = self.score(r, S, C, I, t)
                js = S.js if S is not None else r.js_ok
                cls = self.classify(risk, js)
                lvl, delay = self._level(cls, risk)
                d = Decision(cls, risk, lvl, delay, None, tuple(reasons), t + th.decision_ttl)
            self.cache[dk] = d
        o = Outcome(200, "none", d.cls, d.risk, d.level, delay=d.delay, cached=cached, reasons=d.reasons)
        if d.cls == "confirmed_bot":
            if not self.enforce:
                o.tier = "FULL"
                o.data_t = t
                return o
            # T4 только по сессии/кластеру; кластер, где есть подтверждённые люди («смешанный»), целиком не баним
            if r.sid is not None:
                self.ban(("s", r.sid), t)
            # кластер как ключ T4 только для редкого отпечатка: нет сессий с cs_js и нет оплат (новые релизы браузеров
            # и редкие настоящие браузеры коллективно не наказываются)
            mixed = not C.rare
            clus_botlike = len(C.bl) >= 30 and C.bl_sum / len(C.bl) >= 0.7
            if not mixed and (r.sid is None or hard in ("fake_search_ua", "honeypot_hit") or clus_botlike):
                self.ban(("c", ck), t)
            elif r.sid is None:
                self.ban(("a", ck, r.ip), t)
            self.cache.pop(dk, None)
            o.status, o.level = 403, "T4"
            return o
        return self._serve(r, S, C, d, o, dk)

    def _level(self, cls: str, risk: float):
        th = self.th
        if cls == "human":
            return "T0", 0.0
        if cls == "unknown":
            return "T1", 0.0
        span = max(1e-9, th.t3_min - th.suspected_min)
        if risk < th.t3_min:
            f = min(1.0, max(0.0, (risk - th.suspected_min) / span))
            return "T2", th.t2_delay_min + f * (th.t2_delay_max - th.t2_delay_min)
        return "T3", 0.0

    # ------------------------------------------------------------------ данные D1-A / D1-F
    def _d1(self, r: Request, S, o: Outcome, coarse: bool = False) -> Outcome:
        th = self.th
        t = r.t
        if not r.js_ok:
            o.status = 401                           # нужна сессия с cs_js
            return o
        if coarse:
            o.tier = "D1c"                           # неточный тир: диапазоны цен, корзины остатков
            return o
        Q = self._quota(r)
        e = r.event
        acct = bool(r.account)
        if e is not None and self._has_hold(Q, e, t):
            # «сценарий покупки» = активное удержание мест по этому событию: D1-F без расхода квот D1
            o.tier = "D1F"
            o.data_t = snapshot_time(e, t, th.d1f_ttl)
            return o
        if acct and r.verified_phone:
            if self._d1f_account_ok(Q, e, t):
                o.tier = "D1F"
                o.data_t = snapshot_time(e or 0, t, th.d1f_ttl)
                return o
            # сверх 150 событий/сутки или 12 обновлений события/час: D1-A (по анонимным квотам)
            self.stats["d1f_cap_to_d1a"] += 1
            return self._d1a(Q, r, o, th.d1_anon_events_day, True)
        return self._d1a(Q, r, o, th.d1_account_events_day if acct else th.d1_anon_events_day, not acct)

    def _d1f_account_ok(self, Q: Quota, e, t: float) -> bool:
        th = self.th
        if e is None:
            return True
        known = e in Q.d1f and Q.d1f[e] > t - DAY_S
        if not known:
            if len(Q.d1f) >= th.d1_account_events_day:
                Q.d1f = {k: v for k, v in Q.d1f.items() if v > t - DAY_S}
                if len(Q.d1f) >= th.d1_account_events_day:
                    return False
        dq = Q.d1fref.get(e)
        if dq is None:
            dq = Q.d1fref[e] = deque()
        while dq and dq[0] <= t - 3600.0:
            dq.popleft()
        if len(dq) >= th.d1f_account_refresh_hour:
            return False
        dq.append(t)
        Q.d1f[e] = t
        return True

    def _d1a(self, Q: Quota, r: Request, o: Outcome, lim_u: int, refresh_limited: bool) -> Outcome:
        th = self.th
        t = r.t
        e = r.event
        if e is not None:
            known = e in Q.d1 and Q.d1[e] > t - DAY_S
            if not known:
                if len(Q.d1) >= lim_u and t - Q.d1_clean > 600.0:   # чистим истёкшие записи
                    Q.d1 = {k: v for k, v in Q.d1.items() if v > t - DAY_S}
                    Q.d1_clean = t
                if len(Q.d1) >= lim_u:
                    return self._d1_over(o, "d1_unique_quota")
            if refresh_limited:
                dq = Q.d1ref.get(e)
                if dq is None:
                    dq = Q.d1ref[e] = deque()
                while dq and dq[0] <= t - 3600.0:
                    dq.popleft()
                if len(dq) >= th.d1_anon_refresh_hour:
                    return self._d1_over(o, "d1_refresh_quota")
                dq.append(t)
            Q.d1[e] = t
        o.tier = "D1A"
        o.data_t = snapshot_time(e or 0, t, th.d1a_period)
        return o

    def _d1_over(self, o: Outcome, why: str) -> Outcome:
        o.tier = "D0"                                # сверх квоты: D0 и предложение войти
        o.login_offer = True
        o.reasons = tuple(o.reasons) + (why,)
        self.stats[why] += 1
        return o

    # ------------------------------------------------------------------ схема зала D2
    def _d2(self, r: Request, S, o: Outcome, dk) -> Outcome:
        th = self.th
        t = r.t
        e = r.event
        Q = self._quota(r)
        acct = bool(r.account)
        acct_ok = acct and r.verified_phone
        hold = self._has_hold(Q, e, t)
        rt = hold or acct_ok          # реальное время: активное удержание по событию или аккаунт с подтверждённым телефоном
        # привязка токена: cs_sid + ключ в браузере + семейство UA; JA4/протокол (HTTP/2 vs HTTP/3) в привязку не входят
        bind = (r.sid, r.pop_key, ua_family(r.ua))
        tok = Q.tok.get(e)
        if tok is not None and t < tok[1] and t < tok[0] + th.d2_token_max:
            if tok[3] != bind:
                self.stats["d2_bind_recheck"] += 1     # несовпадение: повторная невидимая проверка, не T4
                o.challenged = True
                if r.js_ok and not r.headless_art:
                    tok[3] = bind
                else:
                    o.captcha = True
                    if self.rng.random() >= r.solve_p:
                        o.status = 403
                        return o
                    tok[3] = bind
            tok[1] = min(t + th.d2_token_ttl, tok[0] + th.d2_token_max)   # продлевается действиями
        else:
            if tok is not None and t - tok[2] < th.d2_reissue_gap:
                self.stats["d2_reissue_throttle"] += 1
                o2 = self._d1(r, S, o)
                o2.login_offer = True
                return o2
            if not (r.js_ok and not r.headless_art):          # невидимая проверка перед повторной выдачей
                o.challenged = True
                o.captcha = True
                if self.rng.random() >= r.solve_p:
                    o.status = 403
                    return o
            lim_h, lim_d = (th.account_seat_hour, th.account_quota_day) if acct else (th.seatmap_quota_hour, th.seatmap_quota_day)
            if not (_pass_quota(Q.seat_h, t, 3600.0, lim_h) and _pass_quota(Q.seat_d, t, DAY_S, lim_d)):
                self.stats["d2_quota_exhausted"] += 1
                o2 = self._d1(r, S, o)                         # при исчерпании жёсткого отказа покупателю нет
                o2.login_offer = True
                return o2
            Q.seat_h.append(t)
            Q.seat_d.append(t)
            Q.tok[e] = [t, min(t + th.d2_token_ttl, t + th.d2_token_max), t, bind]
        if hold:
            o.tier, o.data_t = "D2", t                    # места держит эта сессия: реальное время
            return o
        # просмотр без удержания: бюджет наблюдения (для NV7 и для аккаунта с телефоном)
        last = Q.obs_last.get(e)
        dt = 30.0 if last is None else min(t - last, th.d2_token_ttl)
        Q.obs_last[e] = t
        Q.obs[e] = Q.obs.get(e, 0.0) + dt
        if S is not None:
            S.seat_s += dt
        if rt and Q.obs[e] <= th.obs_budget_acct_s:
            o.tier, o.data_t = "D2", floor(t / th.d2_batch_s) * th.d2_batch_s     # аккаунт с телефоном: пакеты 10-15 с
        else:
            if rt:
                self.stats["d2_budget_slice"] += 1
            o.tier, o.data_t = "D2s", floor(t / th.d2_slice_s) * th.d2_slice_s    # срез раз в 60 с, без стены входа
            if e in self.know.high_demand:
                self.stats["d2s_high_demand"] += 1
        return o

    # ------------------------------------------------------------------ serving by tier
    def _serve(self, r: Request, S, C, d: Decision, o: Outcome, dk) -> Outcome:
        th = self.th
        t = r.t
        level = d.level
        if not self.enforce:
            o.tier = "FULL" if r.path in DATA_PATHS else "D0"
            o.data_t = t
            return o
        # лимиты: human 60/мин (всплеск 120) -> T3; unknown/suspected 30/мин -> 429
        if S is not None:
            c60 = S.pages.counts(t)[2]
        else:
            c60 = C.anon.counts(t)[2]
            # поток без cookie ограничиваем, только если он доминирует в кластере (ротация/скрейпер);
            # свежие первые заходы людей в популярном кластере (CGNAT) лимитом не задеваем
            if len(C.recent) < 0.5 * max(1, C.win.counts(t)[3]):
                c60 = 0
        if r.path in ("event",):
            # скидки доверия не гасят очки объёма, поэтому быстрый, но «живой» (cs_js, ввод) клиент может получить
            # класс unknown; лимит человека (60/мин, всплеск 120) применяем и к такой доверенной сессии
            humanlike = d.cls == "human" or (d.cls == "unknown" and self.trusted(S))
            if humanlike and c60 > th.human_burst_pm:
                level = o.level = "T3"
            elif not humanlike and c60 > th.unknown_limit_pm:
                o.status, o.limited = 429, True
                return o
        # T3: риск 75-79 невидимая проверка; 80-84 или провал невидимой -> управляемая капча
        if level == "T3":
            o.challenged = True
            if self.passes.get(dk, -1) > t:
                pass
            else:
                invisible_ok = r.js_ok and not r.headless_art and d.risk < th.captcha_min
                if invisible_ok:
                    self.passes[dk] = t + th.pass_ttl      # невидимая PoW/JS прошла
                else:
                    o.captcha = True
                    if self.rng.random() < r.solve_p:
                        self.passes[dk] = t + th.pass_ttl
                    else:
                        o.status = 403
                        return o
        if r.path in ("list", "event"):
            o.tier = "D0"
            if r.path == "event" and r.event is not None:
                # публичные «цена от» и статус пересчитываются в тот же такт, что D1-A (кроме «распродано»)
                o.data_t = snapshot_time(r.event, t, th.d1a_period)
            if not r.opaque_ok and r.path == "event":
                o.status, o.tier = 404, "none"
            return o
        # D1/D2 только по непрозрачным ID
        if not r.opaque_ok:
            o.status = 404
            return o
        coarse = d.cls == "suspected_bot"
        if r.path == "hold":
            return self._hold(r, S, C, d, o)
        if r.path == "pay":
            return self._pay(r, S, C, o)
        if r.path == "best":
            # «лучшие доступные»: работают всегда (без стены входа), раскладку мест не раскрывают
            if r.js_ok and d.cls in ("human", "unknown") and d.risk < th.suspected_min:
                o.tier = "BEST"
            else:
                o.status = 401
            return o
        if r.path == "prices":
            return self._d1(r, S, o, coarse)
        if r.path == "seatmap":
            if r.token != "own":
                o.status = 401
            elif r.js_ok and d.cls in ("human", "unknown") and d.risk < th.suspected_min:
                return self._d2(r, S, o, dk)         # D2s срезом 60 с; реальное время только по удержанию/аккаунту с телефоном
            elif r.js_ok and d.cls == "suspected_bot":
                o.tier = "D1c"
            else:
                o.status = 401
            return o
        o.tier = "D0"
        return o

    # ------------------------------------------------------------------ удержания и оплата
    def _hold(self, r: Request, S, C, d: Decision, o: Outcome) -> Outcome:
        th = self.th
        t = r.t
        e = r.event
        o.tier = "D0"
        if not (r.js_ok and d.cls in ("human", "unknown") and d.risk < th.suspected_min):
            o.status, o.hold = 403, "denied_class"
            self.stats["hold_denied_class"] += 1
            return o

        def deny(why: str, login: bool = False) -> Outcome:
            o.hold = "denied_" + why
            o.login_offer = login
            o.reasons = tuple(o.reasons) + ("hold_" + why,)
            self.stats["hold_denied_" + why] += 1
            return o
        Q = self._quota(r)
        self._sweep(Q, t)
        acct = bool(r.account)
        if e in self.know.high_demand and not (acct and r.verified_phone):
            return deny("account_required", True)     # повышенный спрос: удержание только аккаунту с подтверждённым телефоном
        if len(Q.holds) >= (th.hold_acct_active if acct else th.hold_anon_active):
            return deny("active_limit")
        if not _pass_quota(Q.hold_d, t, DAY_S, th.hold_acct_day if acct else th.hold_anon_day):
            return deny("day_limit")
        if not acct and e in self.know.capacity:
            lst = self.anon_held.setdefault(e, [])
            lst[:] = [h for h in lst if h[4] == 0 and h[2] > t]
            if sum(h[3] for h in lst) + r.seats > th.hold_anon_seat_share * self.know.capacity[e]:
                return deny("anon_cap", True)         # доля мест события в анонимных удержаниях ограничена
        ck = (r.ja4, r.h2, r.hdr, r.asn)
        h = [e, t, t + th.hold_ttl, r.seats, 0, r.asn, ck, C.rare]
        Q.holds.append(h)
        Q.hold_d.append(t)
        if not acct:
            self.anon_held.setdefault(e, []).append(h)
        if S is not None:
            S.holds += 1
        o.hold, o.seats = "granted", r.seats
        o.locked_s = min(r.hold_for, th.hold_ttl) if r.pays else th.hold_ttl
        self.stats["hold_granted"] += 1
        return o

    def _pay(self, r: Request, S, C, o: Outcome) -> Outcome:
        """Завершённая оплата: сбрасывает серию истекших удержаний, снимает удержание, учитывается в мониторе событий."""
        t = r.t
        o.tier = "D0"
        Q = self.quota.get(self._qkey(r))
        if Q is not None:
            self._sweep(Q, t)
            for h in Q.holds:
                if h[0] == r.event and h[4] == 0:
                    h[4] = 1
                    Q.holds.remove(h)
                    Q.exp_streak = 0
                    Q.paid_total += 1
                    self._agg_add(("asn", h[5]), t, True)
                    if h[7]:
                        self._agg_add(("c", h[6]), t, True)
                    if S is not None:
                        S.purchase = True
                    C.payments += 1
                    o.hold = "paid"
                    self.stats["payments"] += 1
                    return o
        o.hold = "no_hold"
        return o

    # ------------------------------------------------------------------ partner / declared / legacy
    def _partner(self, r: Request) -> Outcome:
        th = self.th
        wc = self.partner_win.setdefault(r.partner, WinCounter())
        wc.add(r.t)
        n = wc.counts(r.t)[2]
        lim = th.widget_quota_pm if r.sig == "embed_ok" else th.partner_quota_pm
        if self.enforce and n > lim:
            return Outcome(429, "none", "partner", 0, "T0", limited=True, reasons=("over_quota",))
        return Outcome(200, "FEED", "partner", 0, "T0")

    def _legacy(self, r: Request) -> Outcome:
        """partner_legacy: по реестру, без T2-T4, мониторинг + суточная квота; тир данных не расширяет (D0)."""
        key = (r.partner, int(r.t // DAY_S))
        n = self.legacy_n[key] = self.legacy_n.get(key, 0) + 1
        self.stats["legacy_requests"] += 1
        if self.enforce and n > self.know.legacy[r.partner]:
            return Outcome(429, "none", "partner_legacy", 0, "T1", limited=True, reasons=("legacy_daily_quota",))
        return Outcome(200, "D0", "partner_legacy", 0, "T0")

    def _declared(self, r: Request) -> Outcome:
        th = self.th
        wc = self.declared_win.setdefault(r.ip, WinCounter())
        wc.add(r.t)
        o = Outcome(200, "D0", "declared_bot_other", 20, "T1")
        if not self.enforce:
            o.tier = "FULL" if r.path in DATA_PATHS else "D0"
            o.data_t = r.t
            return o
        if r.path in ("prices", "seatmap", "honeypot", "partner_api"):
            o.status, o.tier = 403, "none"     # robots.txt запрещает
        elif wc.counts(r.t)[2] > th.declared_limit_pm:
            o.status, o.tier, o.limited = 429, "none", True
        return o

    # ------------------------------------------------------------------ по-событийный монитор
    def event_monitor(self, min_d1: int = 8, repeats: int = 6) -> dict:
        """Отношения «запросы D1 / просмотры человеком / начала покупки» по событиям.
        Флаг: >= min_d1 запросов D1, меньше одного начала покупки на 4 запроса D1, и какая-то одна сессия
        запросила D1 этого события >= repeats раз (повторный опрос одним клиентом). Только аналитика; решений по сессиям не принимает."""
        flagged = []
        for e, (d1, views, purch, sess) in self.evmon.items():
            if d1 >= min_d1 and purch * 4 < d1 and max(sess.values()) >= repeats:
                flagged.append(e)
        return {"events_seen": len(self.evmon), "flagged": sorted(flagged),
                "d1_requests": sum(v[0] for v in self.evmon.values()),
                "views": sum(v[1] for v in self.evmon.values()),
                "purchase_starts": sum(v[2] for v in self.evmon.values())}


class IPLimiter:
    """Наивный базовый вариант: лимит запросов на IP за 60 с, без классификации. Партнёрские IP в белом списке."""

    def __init__(self, limit_pm: int = 60):
        self.limit = limit_pm
        self.win: dict[str, WinCounter] = {}

    def handle(self, r: Request) -> Outcome:
        if r.sig in ("valid",) or r.path in ("robots", "partner_api", "widget", "hold", "pay", "best"):
            if r.path == "hold":
                return baseline_outcome(r)
            return Outcome(200, "FEED", "n/a", 0, "T0")
        wc = self.win.get(r.ip)
        if wc is None:
            wc = self.win[r.ip] = WinCounter()
        wc.add(r.t)
        if wc.counts(r.t)[2] > self.limit:
            return Outcome(429, "none", "n/a", 0, "T4", limited=True)
        return baseline_outcome(r)


def baseline_outcome(r: Request) -> Outcome:
    """Без защиты: всё отдаётся в реальном времени, удержания без лимитов (до таймера 10 мин)."""
    o = Outcome(200, "FULL" if r.path in DATA_PATHS else "D0", "n/a", 0, "T0", data_t=r.t)
    if r.path == "hold":
        o.tier, o.hold, o.seats = "D0", "granted", r.seats
        o.locked_s = min(r.hold_for, 600.0) if r.pays else 600.0
    elif r.path in ("pay", "best"):
        o.tier = "D0"
    return o
