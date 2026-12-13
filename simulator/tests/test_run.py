"""Детерминизм и сквозной прогон (quick)."""
import json
import os

import pytest

from shieldsim.run import run_all


@pytest.fixture(scope="module")
def quick_run(tmp_path_factory):
    d = tmp_path_factory.mktemp("run")
    res = run_all(str(d / "a"), seed=11, quick=True)
    return d, res


def test_same_seed_same_metrics_json(quick_run):
    d, _ = quick_run
    run_all(str(d / "b"), seed=11, quick=True)
    a = (d / "a" / "metrics.json").read_bytes()
    b = (d / "b" / "metrics.json").read_bytes()
    assert a == b


def test_different_seed_differs(quick_run):
    d, _ = quick_run
    run_all(str(d / "c"), seed=12, quick=True)
    assert (d / "a" / "metrics.json").read_bytes() != (d / "c" / "metrics.json").read_bytes()


def test_outputs_exist_and_required_metric_names(quick_run):
    d, res = quick_run
    assert (d / "a" / "report.md").exists()
    m = json.loads((d / "a" / "metrics.json").read_text(encoding="utf-8"))
    for mode in ("baseline", "iplimit", "shield"):
        for k in ("scrape_share", "records_leaked", "catalog_coverage_bot", "freshness_lag_bot",
                  "human_challenge_rate", "human_block_rate", "human_fpr", "seo_ok", "partner_ok"):
            assert k in m["modes"][mode]["metrics"], (mode, k)
    assert "latency_overhead_p95" in m["modes"]["shield"]["metrics"]
    assert "SIMULATION" in m["label"] and "MODEL" in m["latency_model"]["label"]


def test_shield_invariants_end_to_end(quick_run):
    _, res = quick_run
    s = res["modes"]["shield"]["metrics"]
    b = res["modes"]["baseline"]["metrics"]
    assert s["seo_ok"] == 1.0 and s["seo_403_or_captcha"] == 0
    assert s["partner_ok"] == 1.0
    assert s["human_block_rate"] == 0.0
    assert s["catalog_coverage_bot_precise"] < b["catalog_coverage_bot_precise"]
    assert s["scrape_share_served"] < b["scrape_share_served"]
    assert b["catalog_coverage_bot"] == 1.0


def test_adaptive_and_sensitivity_present(quick_run):
    _, res = quick_run
    assert res["adaptive_attacker"]["ladder"] and res["adaptive_attacker"]["rate_sweep"]
    for sw in res["sensitivity"]["sweeps"].values():
        assert len(sw["points"]) >= 2
