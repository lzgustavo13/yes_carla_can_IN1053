"""Normalize actuation, radar and gateway observations for the IRI."""

from dataclasses import dataclass

from defense.iri_calculator import clamp, finite


def require_positive(*values):
    if any(not finite(value) or value <= 0 for value in values):
        raise ValueError("Expected finite positive configuration values")


@dataclass(frozen=True)
class CurvConfig:
    yaw_at_full_steer: float
    tolerance_deg_s: float
    saturation_error_deg_s: float

    def __post_init__(self):
        require_positive(self.saturation_error_deg_s)
        if not finite(self.yaw_at_full_steer) or self.yaw_at_full_steer == 0:
            raise ValueError("yaw_at_full_steer must be finite and nonzero")
        if not finite(self.tolerance_deg_s) or not 0 <= self.tolerance_deg_s < self.saturation_error_deg_s:
            raise ValueError("Yaw tolerance must be below saturation_error_deg_s")


@dataclass(frozen=True)
class TTCConfig:
    critical_seconds: float
    safe_seconds: float
    min_closing_m_s: float
    max_abs_azimuth_deg: float

    def __post_init__(self):
        require_positive(self.critical_seconds, self.safe_seconds, self.min_closing_m_s, self.max_abs_azimuth_deg)
        if self.critical_seconds >= self.safe_seconds or self.max_abs_azimuth_deg > 180:
            raise ValueError("TTC bounds must increase and radar angle must be <= 180 degrees")


@dataclass(frozen=True)
class CANConfig:
    window_seconds: float
    events_to_saturate: int
    severity: dict
    fallback_severity: float
    block_severity: float

    def __post_init__(self):
        require_positive(self.window_seconds)
        if type(self.events_to_saturate) is not int or not 1 <= self.events_to_saturate <= 4096:
            raise ValueError("events_to_saturate must be an integer in [1, 4096]")
        if not isinstance(self.severity, dict):
            raise ValueError("severity must map gateway reasons to numbers")
        if any(clamp(value) != value for value in
               (*self.severity.values(), self.fallback_severity, self.block_severity)):
            raise ValueError("CAN severities must be in [0, 1]")


def curv_risk(steer, yaw_rate, config):
    if not finite(steer) or not finite(yaw_rate):
        return 0.0
    expected = config.yaw_at_full_steer * min(1.0, max(-1.0, steer))
    error = abs(yaw_rate - expected)
    if error >= config.saturation_error_deg_s:
        return 1.0
    return clamp((error - config.tolerance_deg_s) /
                 (config.saturation_error_deg_s - config.tolerance_deg_s))


def radar_ttc(depth, velocity, azimuth, config):
    """Return seconds to radial contact for a valid, closing detection."""
    if not all(finite(value) for value in (depth, velocity, azimuth)):
        return None
    # CARLA projects target-minus-sensor velocity onto the outward ray.
    closing = -velocity
    if depth <= 0 or closing < config.min_closing_m_s or abs(azimuth) > config.max_abs_azimuth_deg:
        return None
    ttc = depth / closing
    return ttc if finite(ttc) else None


def ttc_risk(ttc, config):
    if not finite(ttc) or ttc < 0 or ttc >= config.safe_seconds:
        return 0.0
    return clamp((config.safe_seconds - ttc) / (config.safe_seconds - config.critical_seconds))


def can_event_severity(reasons, action, config):
    """A frame with several reasons still counts as one event."""
    severity = max((config.severity.get(reason, config.fallback_severity) for reason in reasons), default=0.0)
    if action == "BLOCK":
        severity = max(severity, config.block_severity)
    elif action == "SEND_ERROR":
        severity = max(severity, config.severity.get("send_failed", config.fallback_severity))
    return severity


def can_risk(peak, event_count, config):
    intensity = clamp(event_count / config.events_to_saturate)
    return clamp(peak + (1 - peak) * intensity)
