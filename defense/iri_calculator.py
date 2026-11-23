"""Weighted Noisy-OR with no CARLA or CAN dependencies."""

from dataclasses import dataclass
import math


def finite(value):
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


def clamp(value):
    if not finite(value):
        raise ValueError("Expected a finite number")
    return min(1.0, max(0.0, value))


@dataclass(frozen=True)
class RiskAssessment:
    iri: float
    dominant_cue: str
    risk_level: str


@dataclass(frozen=True)
class IRICalculator:
    w_curv: float
    w_ttc: float
    w_can: float
    warning: float
    critical: float

    def __post_init__(self):
        for value in (self.w_curv, self.w_ttc, self.w_can, self.warning, self.critical):
            if clamp(value) != value:
                raise ValueError("Weights and thresholds must be in [0, 1]")
        if self.warning >= self.critical:
            raise ValueError("warning must be lower than critical")

    def compute(self, r_curv, r_ttc, r_can):
        contributions = {
            "CURV": self.w_curv * clamp(r_curv),
            "TTC": self.w_ttc * clamp(r_ttc),
            "CAN": self.w_can * clamp(r_can),
        }
        # Equivalent to 1 - product(1 - contribution), without subtraction near 1.
        iri = 0.0
        for value in contributions.values():
            iri += (1 - iri) * value
        iri = clamp(iri)
        dominant = max(contributions, key=contributions.get) if iri > 0 else "NONE"
        level = "CRITICAL" if iri >= self.critical else "WARNING" if iri >= self.warning else "LOW"
        return RiskAssessment(iri, dominant, level)
