"""Smooth the IRI and report advisory transitions without controlling the vehicle."""

from dataclasses import dataclass
import math

from defense.iri_calculator import clamp, finite


FIELDS = ("iri_smoothed", "advisory_level", "advisory_transition", "advisory_guidance")

GUIDANCE = {
    "CURV": "Inspect steering and yaw telemetry",
    "TTC": "Check the obstacle ahead in CARLA",
    "CAN": "Review recent gateway decisions",
}


@dataclass(frozen=True)
class AdvisoryConfig:
    time_constant_seconds: float = 0.5
    release_ratio: float = 0.9

    def __post_init__(self):
        if not finite(self.time_constant_seconds) or self.time_constant_seconds <= 0:
            raise ValueError("Advisory time_constant_seconds must be finite and positive")
        if not finite(self.release_ratio) or not 0 < self.release_ratio <= 1:
            raise ValueError("Advisory release_ratio must be in (0, 1]")


class RiskAdvisory:
    def __init__(self, calculator, config):
        self.calculator = calculator
        self.config = config
        self.last_time = None
        self.smoothed = None
        self.level = "UNAVAILABLE"

    def update(self, now, iri, dominant, available):
        previous = self.level
        if not finite(now) or (self.last_time is not None and now < self.last_time):
            raise ValueError("Advisory requires monotonic timestamps")
        if not available:
            self.smoothed = None
            self.level = "UNAVAILABLE"
        else:
            iri = clamp(iri)
            if self.smoothed is None:
                self.smoothed = iri
            else:
                alpha = -math.expm1(-(now - self.last_time) / self.config.time_constant_seconds)
                self.smoothed += alpha * (iri - self.smoothed)
            self.level = self.classify(previous)
        self.last_time = now

        transition = guidance = ""
        if previous != self.level:
            transition = f"{previous}->{self.level}"
            if self.level == "UNAVAILABLE":
                guidance = "Check the availability of risk inputs"
            elif self.level == "LOW":
                guidance = "Continue monitoring"
            else:
                guidance = GUIDANCE.get(dominant, "Review recent risk observations")
        return dict(iri_smoothed=self.smoothed, advisory_level=self.level,
                    advisory_transition=transition, advisory_guidance=guidance)

    def classify(self, previous):
        critical = self.calculator.critical
        warning = self.calculator.warning
        if previous == "CRITICAL":
            critical *= self.config.release_ratio
        if previous in {"WARNING", "CRITICAL"}:
            warning *= self.config.release_ratio
        if self.smoothed >= critical:
            return "CRITICAL"
        if self.smoothed >= warning:
            return "WARNING"
        return "LOW"
