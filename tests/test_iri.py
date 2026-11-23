"""Pure calculations for the experimental intrusion risk index."""

import math

import pytest

from defense.iri_advisory import AdvisoryConfig, RiskAdvisory
from defense.iri_calculator import IRICalculator
from defense.risk_cues import (
    CANConfig, CurvConfig, TTCConfig, can_event_severity, can_risk, curv_risk, radar_ttc, ttc_risk,
)


def test_noisy_or_combines_cues_and_reports_weighted_dominance():
    calculator = IRICalculator(0.33, 0.34, 0.33, 0.30, 0.60)
    baseline = calculator.compute(0, 0, 0)
    single = calculator.compute(0, 1, 0)
    combined = calculator.compute(1, 1, 1)
    assert (baseline.iri, baseline.dominant_cue, baseline.risk_level) == (0, "NONE", "LOW")
    assert (single.iri, single.dominant_cue, single.risk_level) == (0.34, "TTC", "WARNING")
    assert combined.iri == pytest.approx(1 - 0.67 * 0.66 * 0.67)
    assert combined.iri > single.iri > baseline.iri
    assert combined.risk_level == "CRITICAL"
    assert calculator.compute(1, 0, 0).dominant_cue == "CURV"
    assert calculator.compute(0, 0, 1).dominant_cue == "CAN"
    assert calculator.compute(1, 0.98, 0).dominant_cue == "TTC"


def test_noisy_or_clamps_inputs_and_classifies_threshold_boundaries():
    calculator = IRICalculator(0.25, 0.5, 1.0, 0.25, 0.5)
    assert calculator.compute(2, -0.3, 0).risk_level == "WARNING"
    assert calculator.compute(0, 1, -100).risk_level == "CRITICAL"
    assert calculator.compute(100, 100, 100).iri == 1.0
    with pytest.raises(ValueError):
        calculator.compute(math.nan, 0, 0)
    with pytest.raises(ValueError):
        IRICalculator(0.33, 0.34, 0.33, 0.60, 0.30)


@pytest.mark.parametrize("steer,yaw,expected", [
    (0, 5, 0.0),
    (-0.5, -15, 0.0),
    (0, 40, 1.0),
    (1, -20, 1.0),
    (0.8, 0, 18 / 34),
    (None, 50, 0.0),
])
def test_curv_risk_uses_signed_yaw_error_and_ignores_small_noise(steer, yaw, expected):
    assert curv_risk(steer, yaw, CurvConfig(30, 6, 40)) == pytest.approx(expected)


@pytest.mark.parametrize("depth,velocity,azimuth,expected_ttc,expected_risk", [
    (50, -5, 0, 10, 0.0),
    (2, -5, 0, 0.4, 1.0),
    (5, -2, 0, 2.5, 1.5 / 3.3),
    (2, 5, 0, None, 0.0),
    (2, 0, 0, None, 0.0),
    (2, -1e-10, 0, None, 0.0),
    (2, -5, 15, None, 0.0),
    (-1, -5, 0, None, 0.0),
    (None, -5, 0, None, 0.0),
    (math.inf, -5, 0, None, 0.0),
])
def test_ttc_handles_closing_sign_and_invalid_detections(depth, velocity, azimuth, expected_ttc, expected_risk):
    config = TTCConfig(0.7, 4, 0.25, 12)
    ttc = radar_ttc(depth, velocity, azimuth, config)
    assert ttc == expected_ttc
    assert ttc_risk(ttc, config) == pytest.approx(expected_risk)


def test_can_risk_uses_worst_reason_and_increases_with_event_intensity():
    config = CANConfig(1, 12, {"frequency_exceeded": 0.65, "invalid_frame": 0.9}, 0.5, 0.95)
    assert can_risk(can_event_severity([], "ALLOW", config), 0, config) == 0
    frequency = can_event_severity(["frequency_exceeded"], "ALLOW", config)
    assert frequency == 0.65
    assert frequency < can_risk(frequency, 1, config) < can_risk(frequency, 8, config)
    assert can_risk(frequency, 12, config) == 1
    assert can_event_severity(["invalid_frame", "frequency_exceeded"], "ALLOW", config) == 0.9
    assert can_event_severity(["new_gateway_reason"], "BLOCK", config) == 0.95


def test_advisory_cleans_short_spikes_and_uses_hysteresis_for_resolution():
    advisory = RiskAdvisory(IRICalculator(0.33, 0.34, 0.33, 0.30, 0.60), AdvisoryConfig())
    assert advisory.update(0, 0, "NONE", True)["advisory_level"] == "LOW"
    spike = advisory.update(0.25, 0.68, "CAN", True)
    assert spike["iri_smoothed"] == pytest.approx(0.68 * (1 - math.exp(-0.5)))
    assert spike["advisory_level"] == "LOW"
    sustained = advisory.update(2, 0.68, "CAN", True)
    assert sustained["advisory_transition"] == "LOW->CRITICAL"
    assert sustained["advisory_guidance"] == "Review recent gateway decisions"
    held = advisory.update(3, 0.57, "TTC", True)
    assert 0.54 <= held["iri_smoothed"] < 0.60
    assert held["advisory_level"] == "CRITICAL"
    assert held["advisory_transition"] == ""
    assert advisory.update(4, 0, "NONE", True)["advisory_transition"] == "CRITICAL->LOW"


def test_advisory_clears_history_when_all_inputs_expire():
    advisory = RiskAdvisory(IRICalculator(0.33, 0.34, 0.33, 0.30, 0.60), AdvisoryConfig())
    assert advisory.update(0, 0.68, "TTC", True)["advisory_level"] == "CRITICAL"
    missing = advisory.update(0.25, 0, "NONE", False)
    assert missing["advisory_transition"] == "CRITICAL->UNAVAILABLE"
    assert missing["iri_smoothed"] is None
    assert advisory.update(0.5, 0, "NONE", True)["iri_smoothed"] == 0
