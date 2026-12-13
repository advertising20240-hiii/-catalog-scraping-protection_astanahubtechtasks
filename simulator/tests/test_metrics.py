"""Метрики проектного документа (раздел 9) на крошечных ручных фикстурах."""
import pytest

from shieldsim.metrics import Rec, compute_metrics, freshness_lag, per_agent


def R(**kw):
    return Rec(**kw)


def test_scrape_share_and_served_share():
    recs = [R(group="human", cls="human"),
            R(group="bot", kind="b", cls="suspected_bot", status=200, tier="D1A", event=1),
            R(group="bot", kind="b", cls="confirmed_bot", status=403, tier="none", event=2),
            R(group="human", cls="unknown")]
    m = compute_metrics(recs, 10, [])
    assert m["scrape_share"] == pytest.approx(0.5)             # suspected+confirmed / все запросы каталога
    assert m["scrape_share_truth"] == pytest.approx(0.5)
    assert m["scrape_share_served"] == pytest.approx(1 / 3)    # 200-ответы: human, bot(D1), human


def test_records_leaked_and_coverage():
    recs = [R(group="bot", event=1, tier="D1F", path="prices"),
            R(group="bot", event=2, tier="D2", path="seatmap"),
            R(group="bot", event=2, tier="D1F", path="prices"),      # дубль события
            R(group="bot", event=7, tier="D1A", path="prices"),      # срез D1-A: точные цены, но не «свежие»
            R(group="bot", event=3, tier="D0", path="event"),          # D0 — не утечка
            R(group="bot", event=4, tier="D1c", path="prices"),        # неточный тир: утечка, но не точная
            R(group="bot", event=5, tier="D1F", path="prices", status=403),   # не отдано
            R(group="human", event=6, tier="D2", path="seatmap")]      # человек не считается
    m = compute_metrics(recs, 10, [])
    assert m["records_leaked"] == 2 and m["records_leaked_precise"] == 2 and m["records_leaked_exact"] == 3
    assert m["records_snapshot"] == 1 and m["records_leaked_any"] == 4      # срез D1-A отдельно от свежих данных
    assert m["catalog_coverage_bot"] == pytest.approx(0.4)
    assert m["catalog_coverage_bot_precise"] == pytest.approx(0.2)         # D1-F или D2
    assert m["catalog_coverage_bot_exact"] == pytest.approx(0.3)           # плюс D1-A
    assert m["catalog_coverage_bot_d0"] == pytest.approx(0.1)
    assert m["records_leaked_d2"] == 1


def test_freshness_lag_median_with_censoring():
    fetch = {5: [100.0, 500.0], 7: [10.0]}
    changes = [(50.0, 5), (200.0, 5), (600.0, 5), (20.0, 9)]          # событие 9 бот не видел: исключено
    # лаги: 100-50=50; 500-200=300; 600 -> нет после: 1000-600=400; событие 9 пропущено => медиана 300
    assert freshness_lag(fetch, changes, t_end=1000.0) == pytest.approx(300.0)
    assert freshness_lag({}, changes) is None


def test_freshness_uses_data_time_of_snapshot_not_request_time():
    # срез D1-A, запрошенный в t=500, актуален на data_t=100: изменение в 200 в нём ещё не видно
    fetch = {1: [(500.0, 100.0), (900.0, 880.0)]}
    assert freshness_lag(fetch, [(50.0, 1)], t_end=1000.0) == pytest.approx(450.0)    # виден уже в первом (data_t 100 >= 50)
    assert freshness_lag(fetch, [(200.0, 1)], t_end=1000.0) == pytest.approx(700.0)   # виден только во втором: 900-200


def test_freshness_lag_bot_only_detected_bots_and_stealth_separately():
    recs = [R(group="bot", agent="a", kind="k", event=1, t=100.0, tier="D1A", path="prices", data_t=60.0, cls="suspected_bot"),
            R(group="bot", agent="a", kind="k", event=1, t=900.0, tier="D1c", path="prices", cls="suspected_bot"),   # неточный не считается
            R(group="bot", agent="s", kind="stealth_monitor", event=1, t=400.0, tier="D1A", path="prices", data_t=300.0, cls="human"),
            R(group="human", event=1, t=120.0, tier="D1F", path="prices")]
    m = compute_metrics(recs, 5, [(50.0, 1)], t_end=1000.0)
    assert m["freshness_lag_bot"] == pytest.approx(50.0)                  # только обнаруженный тип клиента a
    assert m["freshness_lag_stealth_monitor"] == pytest.approx(350.0)     # необнаруженный монитор отдельно
    assert m["freshness_lag_bot_all"] == pytest.approx(50.0)              # лучшее знание: a с t=100 (данные 60 >= 50)
    assert compute_metrics([R(group="human")], 5, [(50.0, 1)])["freshness_lag_bot"] is None


def test_human_rates_are_per_session_and_fpr_from_purchasers():
    recs = [R(agent="a", group="human", challenged=True),
            R(agent="a", group="human"),                                   # та же сессия: считается один раз
            R(agent="b", group="human", level="T4", status=403, cls="confirmed_bot", purchase=True),
            R(agent="c", group="human", cls="suspected_bot"),
            R(agent="d", group="human", status=429, limited=True),
            R(agent="p", group="human", purchase=True),
            R(agent="p2", group="human", purchase=True, challenged=True),
            R(agent="e", group="bot", challenged=True, level="T4", status=403)]   # бот не считается
    m = compute_metrics(recs, 5, [])
    assert m["human_sessions"] == 6
    assert m["human_challenge_rate"] == pytest.approx(2 / 6)
    assert m["human_block_rate"] == pytest.approx(1 / 6)
    assert m["human_fpr_all_sessions"] == pytest.approx(2 / 6)              # b (confirmed) и c (suspected)
    assert m["human_purchasers"] == 3                                      # b, p, p2
    assert m["human_fpr"] == pytest.approx(1 / 3)                          # только покупатели
    assert m["human_challenge_rate_purchasers"] == pytest.approx(1 / 3)
    assert m["human_block_rate_purchasers"] == pytest.approx(1 / 3)
    assert m["human_limited_rate"] == pytest.approx(1 / 6)
    assert compute_metrics([R(group="human")], 5, [])["human_fpr"] is None


def test_seo_and_partner_ok():
    recs = [R(group="search", status=200), R(group="search", status=200), R(group="search", status=200),
            R(group="search", status=403, challenged=True),
            R(group="search", status=301), R(group="search", status=404), R(group="search", status=503),
            R(group="partner", status=200), R(group="partner", status=429, over_quota=True),
            R(group="partner", status=429)]                                  # в квоте, но 429 -> провал
    m = compute_metrics(recs, 5, [])
    assert m["seo_ok"] == pytest.approx(5 / 7)   # 301/404 не сбой; 403 и 503 сбой
    assert m["seo_403_or_captcha"] == 1
    assert m["partner_ok"] == pytest.approx(0.5)                             # в квоте: 200 и 429
    assert m["partner_over_quota_429_share"] == pytest.approx(1.0)


def test_empty_denominators_are_none_not_zero_division():
    m = compute_metrics([], 10, [])
    assert m["scrape_share"] is None and m["seo_ok"] is None and m["human_challenge_rate"] is None


def test_per_agent_detection_latency():
    recs = [R(kind="k", group="bot", t=0.0, cls="unknown"), R(kind="k", group="bot", t=5.0, cls="unknown"),
            R(kind="k", group="bot", t=9.0, cls="suspected_bot"), R(kind="k", group="bot", t=10.0, cls="confirmed_bot")]
    a = per_agent(recs, 10)["k"]
    assert a["detection_after_s"] == 9.0 and a["requests_before_detection"] == 2
    assert a["classified_bot_share"] == pytest.approx(0.5)


def test_snapshot_only_events_and_detection_rate_and_human_seatmap_ux():
    recs = [R(group="bot", event=1, tier="D2s", path="seatmap", cls="human"),            # срез D2s
            R(group="bot", event=1, tier="D1A", path="prices", cls="human"),
            R(group="bot", event=2, tier="D1F", path="prices", cls="suspected_bot"),
            R(group="bot", event=2, tier="D2s", path="seatmap", cls="suspected_bot"),    # свежие данные уже есть: не «только срез»
            R(group="bot", event=3, tier="D1A", path="prices", cls="suspected_bot"),
            R(group="human", event=4, tier="D2", path="seatmap"),
            R(group="human", event=5, tier="D2s", path="seatmap"),
            R(group="human", event=6, tier="D2s", path="seatmap"),
            R(group="human", event=7, tier="D1A", path="seatmap", login_offer=True)]
    m = compute_metrics(recs, 10, [])
    assert m["records_leaked"] == 1 and m["records_snapshot"] == 2          # {2} свежее; {1, 3} только срезы
    assert m["scrape_detection_rate"] == pytest.approx(3 / 5)               # 3 из 5 запросов ботов классифицированы
    assert m["human_seatmap_realtime_share"] == pytest.approx(1 / 4)
    assert m["human_seatmap_snapshot_share"] == pytest.approx(2 / 4)
    assert m["human_seatmap_login_offer_share"] == pytest.approx(1 / 4)


def test_hold_metrics_locked_seat_hours_and_peak_share():
    recs = [R(group="bot", path="hold", event=1, t=0.0, hold="granted", seats=10, locked_s=600.0),
            R(group="bot", path="hold", event=1, t=100.0, hold="granted", seats=10, locked_s=600.0),
            R(group="bot", path="hold", event=1, t=200.0, hold="denied_day_limit"),
            R(group="human", path="hold", event=2, t=0.0, hold="denied_account_required", login_offer=True)]
    m = compute_metrics(recs, 5, [], capacity={1: 200, 2: 100})
    assert m["holds_bot_granted"] == 2 and m["holds_bot_attempts"] == 3
    assert m["locked_seat_hours_bot"] == pytest.approx(20 * 600 / 3600)
    assert m["bot_peak_locked_share_max"] == pytest.approx(20 / 200)          # оба удержания пересекаются во времени
    assert m["holds_human_denied_share"] == 1.0 and m["human_hold_login_prompt_share"] == 1.0
