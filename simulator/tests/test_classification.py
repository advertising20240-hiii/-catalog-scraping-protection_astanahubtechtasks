"""Классификация каждого типа типа клиента (тип клиента в одиночку, малый масштаб)."""
import pytest

from shieldsim.agents import build_traffic
from shieldsim.catalog import Catalog
from shieldsim.config import SimConfig
from shieldsim.engine import Shield

BOT = ("suspected_bot", "confirmed_bot")
CAT = Catalog(1, 2000)


def run_kind(kind, **kw):
    cfg = SimConfig(scale=0.1, include=(kind,), **kw)
    reqs = build_traffic(cfg, CAT)
    sh = Shield(enforce=True)
    outs = [(r, sh.handle(r)) for r in reqs]
    assert outs, kind
    return outs


def share(outs, pred):
    return sum(1 for r, o in outs if pred(o)) / len(outs)


@pytest.mark.parametrize("kind", ["human_desktop", "human_mobile_cgnat", "human_power"])
def test_humans_never_bot_and_mostly_human(kind):
    outs = run_kind(kind)
    assert share(outs, lambda o: o.cls in BOT) == 0
    assert share(outs, lambda o: o.status != 200) == 0
    assert share(outs, lambda o: o.cls == "human") > 0.8   # первая страница сессии - unknown (нет cookie/JS)


@pytest.mark.parametrize("kind,cls", [("googlebot", "verified_search"), ("yandexbot", "verified_search"),
                                      ("partner_api", "partner"), ("partner_widget", "partner")])
def test_legit_bots_and_partners_classes(kind, cls):
    outs = run_kind(kind)
    assert share(outs, lambda o: o.cls in (cls, "robots", "partner")) == 1.0


def test_fake_googlebot_confirmed():
    outs = run_kind("fake_googlebot")
    assert share(outs, lambda o: o.cls == "confirmed_bot") == 1.0
    assert all(o.status in (403, 404) for r, o in outs)


def test_declared_bot_is_declared_class_public_tier_only():
    outs = run_kind("declared_bot")
    assert share(outs, lambda o: o.cls in ("declared_bot_other", "robots")) == 1.0
    assert all(o.tier in ("D0",) for r, o in outs)


@pytest.mark.parametrize("kind", ["naive_scraper", "rotating_scraper", "rotating_impersonated", "price_monitor"])
def test_cheap_scrapers_flagged(kind):
    outs = run_kind(kind)
    assert share(outs, lambda o: o.cls in BOT) > 0.95
    assert not any(o.tier in ("D1A", "D1F", "D2", "D2s", "FULL") for r, o in outs)   # точных данных нет


def test_google_user_fetcher_declared_d0_and_partner_legacy_class():
    outs = run_kind("google_user_fetcher")
    assert share(outs, lambda o: o.cls == "declared_bot_other" and o.tier == "D0") == 1.0
    from shieldsim.engine import Knowledge
    cfg = SimConfig(scale=0.1, include=("partner_legacy",))
    reqs = build_traffic(cfg, CAT)
    sh = Shield(know=Knowledge(legacy={"legacy1": 2400}))
    os_ = [sh.handle(r) for r in reqs]
    assert all(o.cls == "partner_legacy" and o.level in ("T0", "T1") for o in os_)


def test_headless_and_distributed_partially_flagged_and_throttled():
    # честное ожидание: мимикрия частично проходит, но заметная доля ловится
    for kind, lo in (("headless_residential", 0.3), ("distributed_scraper", 0.5)):
        outs = run_kind(kind)
        assert share(outs, lambda o: o.cls in BOT) > lo, kind


def test_numeric_id_enumeration_gets_404_not_data():
    from helpers import hreq
    sh = Shield()
    o = sh.handle(hreq(10.0, "prices", 5, sid="hh", opaque_ok=False))
    assert o.status == 404 and o.tier == "none"
