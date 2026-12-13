"""Каталог ~1300 событий: площадки, сектора, цены, остатки; изменения за 24 ч."""
from __future__ import annotations

import hashlib

import numpy as np

from .model import DAY


class Catalog:
    def __init__(self, seed: int = 7, n_events: int = 1300, n_venues: int = 60):
        rng = np.random.default_rng(seed)
        self.n = n_events
        self.venue = rng.integers(0, n_venues, n_events)
        self.n_sectors = rng.integers(4, 9, n_events)
        self.category = rng.integers(0, 6, n_events)
        self.date_day = rng.integers(1, 180, n_events)
        self.price0 = rng.choice([2000, 3500, 5000, 8000, 12000, 20000], size=(n_events, 8)) * (
            1 + 0.3 * np.arange(8) / 8)
        self.seats0 = rng.integers(40, 600, size=(n_events, 8))
        # популярность ~ Ципф, раздача по событиям случайна
        w = 1.0 / np.arange(1, n_events + 1) ** 0.8
        rng.shuffle(w)
        self.pop = w / w.sum()
        self._cum = np.cumsum(self.pop)
        self.order_by_date = np.argsort(self.date_day, kind="stable")  # порядок в списках
        # изменения цен/остатков за 24 ч: популярные события меняются чаще
        lam = 1.0 + 7.0 * (self.pop / self.pop.max()) ** 0.5
        self.change_times: list[list[float]] = []
        self._changes: list[list[tuple]] = []   # (t, sector, price_mult, sold)
        flat = []
        for e in range(n_events):
            k = int(rng.poisson(lam[e]))
            ts = np.sort(rng.uniform(0, DAY, k))
            self.change_times.append([float(x) for x in ts])
            ch = []
            for t in ts:
                s = int(rng.integers(0, self.n_sectors[e]))
                if rng.random() < 0.3:
                    ch.append((float(t), s, float(rng.choice([0.9, 1.1, 1.15, 1.25])), 0))
                else:
                    ch.append((float(t), s, 1.0, int(rng.integers(1, 25))))
                flat.append((float(t), e))
            self._changes.append(ch)
        flat.sort()
        self.changes = flat                      # (t, event) — все изменения
        self.popular = [int(i) for i in np.argsort(-self.pop)]  # от самых популярных
        self._oid = [hashlib.sha256(f"ts-salt-{seed}-{e}".encode()).hexdigest()[:12] for e in range(n_events)]
        self.list_page_size = 20
        pos = np.empty(n_events, dtype=int)
        pos[self.order_by_date] = np.arange(n_events)
        self.list_page = pos // self.list_page_size   # номер страницы списка для события
        self.n_list_pages = (n_events + self.list_page_size - 1) // self.list_page_size

    def unpopular(self) -> frozenset:
        """Нижняя половина каталога по популярности (для признака NV6)."""
        return frozenset(self.popular[self.n // 2:])

    def high_demand(self, top: int = 100) -> frozenset:
        """События «повышенного спроса»: самые популярные."""
        return frozenset(self.popular[:top])

    def capacity(self) -> dict:
        """Число мест события (сумма по секторам)."""
        return {e: int(self.seats0[e, :int(self.n_sectors[e])].sum()) for e in range(self.n)}

    def d0_changes(self) -> list:
        """Изменения, видимые в публичном D0 («цена от» и статус наличия): (t, событие, немедленно).
        Немедленно = переход в «распродано»."""
        if getattr(self, "_d0c", None) is not None:
            return self._d0c
        out = []
        for e in range(self.n):
            ns = int(self.n_sectors[e])
            price = [float(self.price0[e, s]) for s in range(ns)]
            left = [int(self.seats0[e, s]) for s in range(ns)]

            def state():
                tot = sum(left)
                return min(price), ("sold_out" if tot == 0 else ("few" if tot < 40 else "on_sale"))
            cur = state()
            for (tc, s, mult, sold) in self._changes[e]:
                price[s] *= mult
                left[s] = max(0, left[s] - sold)
                new = state()
                if new != cur:
                    out.append((tc, e, new[1] == "sold_out" and cur[1] != "sold_out"))
                    cur = new
        out.sort()
        self._d0c = out
        return out

    def changes_by_event(self) -> dict:
        return {e: list(ts) for e, ts in enumerate(self.change_times)}

    def oid(self, e: int) -> str:
        """Непрозрачный идентификатор (в API нельзя перебрать /event/1..N)."""
        return self._oid[e]

    def sample_events(self, rng, k: int, unique: bool = True) -> list[int]:
        k = min(k, self.n)
        if not unique:
            return [int(x) for x in np.searchsorted(self._cum, rng.random(k) * self._cum[-1])]
        out, seen = [], set()
        while len(out) < k:
            for x in np.searchsorted(self._cum, rng.random(k * 2) * self._cum[-1]):
                x = min(int(x), self.n - 1)
                if x not in seen:
                    seen.add(x)
                    out.append(x)
                    if len(out) == k:
                        break
        return out

    def snapshot(self, e: int, t: float) -> dict:
        """Состояние события в момент t: цены/остатки по секторам (для демонстрации модели)."""
        ns = int(self.n_sectors[e])
        price = [float(self.price0[e, s]) for s in range(ns)]
        left = [int(self.seats0[e, s]) for s in range(ns)]
        for (tc, s, mult, sold) in self._changes[e]:
            if tc > t:
                break
            price[s] *= mult
            left[s] = max(0, left[s] - sold)
        return {"min_price": min(price), "price": price, "left": left,
                "status": "sold_out" if sum(left) == 0 else ("few" if sum(left) < 40 else "on_sale")}
