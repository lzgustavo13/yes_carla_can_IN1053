#!/usr/bin/env python3
"""Read-only Intrusion Risk Index monitor for the virtual CAN lab."""

import argparse
from collections import deque
from contextlib import ExitStack
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
from itertools import count
import json
from pathlib import Path
import signal
import subprocess
import sys
import time

import can
from cantools.database.errors import DecodeError

from can_network.constants import VCAN_CHANNEL
from can_network.dbc import REQUIRED_SIGNALS, SENSOR_MESSAGES, load_and_validate
from defense.gateway_topology import validate_virtual_interfaces
from defense.iri_advisory import FIELDS as ADVISORY_FIELDS, AdvisoryConfig, RiskAdvisory
from defense.iri_calculator import IRICalculator, finite
from defense.risk_cues import (
    CANConfig, CurvConfig, TTCConfig, can_event_severity, can_risk,
    curv_risk, radar_ttc, require_positive, ttc_risk,
)

ROOT = Path(__file__).resolve().parent
MAX_GATEWAY_ROWS_PER_POLL = 2048
MAX_TELEMETRY_FRAMES_PER_POLL = 512


@dataclass(frozen=True)
class MonitorConfig:
    iri: IRICalculator
    curv: CurvConfig
    ttc: TTCConfig
    can: CANConfig
    output_interval_seconds: float
    sensor_max_age_seconds: float
    curv_max_skew_seconds: float
    advisory: AdvisoryConfig = AdvisoryConfig()

    def __post_init__(self):
        require_positive(self.output_interval_seconds, self.sensor_max_age_seconds, self.curv_max_skew_seconds)

    @classmethod
    def load(cls, path):
        with path.open(encoding="utf-8") as stream:
            config = json.load(stream)
        if not isinstance(config, dict):
            raise ValueError("IRI configuration must be a JSON object")
        for name, model in (("iri", IRICalculator), ("curv", CurvConfig), ("ttc", TTCConfig), ("can", CANConfig)):
            if not isinstance(config.get(name), dict):
                raise ValueError(f"Missing IRI configuration section: {name}")
            config[name] = model(**config[name])
        if "advisory" in config:
            config["advisory"] = AdvisoryConfig(**config["advisory"])
        return cls(**config)


@dataclass(frozen=True)
class GatewayRecord:
    timestamp: float
    action: str
    reasons: tuple


class GatewayRecords:
    """Read completed DecisionLog rows; retry a partial write on the next poll."""

    def __init__(self, stream):
        self.stream = stream
        self.header = next(csv.reader([stream.readline()]))
        if not {"timestamp", "action", "reasons"}.issubset(self.header):
            raise ValueError("Expected a gateway CSV with timestamp, action and reasons columns")

    def read(self, limit=None):
        while limit is None or limit > 0:
            position = self.stream.tell()
            line = self.stream.readline()
            if not line.endswith("\n"):
                self.stream.seek(position)
                break
            fields = next(csv.reader([line]))
            if len(fields) != len(self.header):
                raise ValueError("Incomplete gateway CSV row")
            row = dict(zip(self.header, fields))
            timestamp = float(row["timestamp"])
            if not finite(timestamp):
                raise ValueError("Invalid gateway CSV timestamp")
            if limit is not None:
                limit -= 1
            yield GatewayRecord(timestamp, row["action"], tuple(filter(None, row["reasons"].split(";"))))


class MonitorState:
    def __init__(self, config):
        self.config = config
        self.steer_sample = self.yaw_sample = self.gateway_at = None
        self.radar = deque(maxlen=2048)
        self.events = deque(maxlen=4096)

    def observe_radar(self, now, depth, velocity, azimuth):
        if not (all(finite(value) for value in (depth, velocity, azimuth)) and depth > 0):
            return
        if abs(azimuth) <= self.config.ttc.max_abs_azimuth_deg:
            ttc = radar_ttc(depth, velocity, azimuth, self.config.ttc)
            self.radar.append((now, ttc_risk(ttc, self.config.ttc), ttc, depth, velocity))

    def observe_gateway(self, now, record):
        # Keep the deque ordered if the producer's wall clock moves backwards.
        now = max(now, self.gateway_at) if self.gateway_at is not None else now
        self.gateway_at = now
        severity = can_event_severity(record.reasons, record.action, self.config.can)
        if severity > 0:
            self.events.append((now, severity, ";".join(record.reasons) or record.action))

    def snapshot(self, now):
        cfg = self.config
        cutoff = now - cfg.sensor_max_age_seconds
        steer = self.steer_sample[1] if self.steer_sample and self.steer_sample[0] > cutoff else None
        yaw = self.yaw_sample[1] if self.yaw_sample and self.yaw_sample[0] > cutoff else None
        curv_available = (steer is not None and yaw is not None
                          and abs(self.steer_sample[0] - self.yaw_sample[0]) <= cfg.curv_max_skew_seconds)
        r_curv = curv_risk(steer, yaw, cfg.curv) if curv_available else 0.0

        while self.radar and self.radar[0][0] <= cutoff:
            self.radar.popleft()
        # Prefer the closest contact time, even when several targets saturate.
        target = min(self.radar, key=lambda item: (item[2] if item[2] is not None else float("inf"), -item[0]),
                     default=(None, 0.0, None, None, None))
        _, r_ttc, ttc, depth, velocity = target

        cutoff = now - cfg.can.window_seconds
        while self.events and self.events[0][0] <= cutoff:
            self.events.popleft()
        _, peak, event = max(self.events, key=lambda item: (item[1], item[0]), default=(None, 0.0, ""))
        r_can = can_risk(peak, len(self.events), cfg.can)
        assessment = cfg.iri.compute(r_curv, r_ttc, r_can)
        return dict(r_curv=r_curv, r_ttc=r_ttc, r_can=r_can, iri=assessment.iri,
                    dominant_cue=assessment.dominant_cue, risk_level=assessment.risk_level,
                    steer=steer, yaw_rate_deg_s=yaw, radar_depth_m=depth,
                    radar_velocity_m_s=velocity, ttc_seconds=ttc, security_event=event,
                    security_event_count=len(self.events), curv_available=curv_available,
                    ttc_available=bool(self.radar),
                    can_available=self.gateway_at is not None and self.gateway_at > cutoff)


class Telemetry:
    """Decode the lab's existing CAN messages by their DBC definitions."""

    def __init__(self, dbc_path):
        database, _ = load_and_validate(dbc_path)
        self.messages = {}
        for name in ("STEER", "IMU_GYRO", "RADAR_TARGET"):
            try:
                message = database.get_message_by_name(name)
            except KeyError as exc:
                raise ValueError(f"IRI requires the DBC message {name}") from exc
            self.messages[message.frame_id, message.is_extended_frame] = message

    def filters(self):
        return [dict(can_id=can_id, can_mask=0x1FFFFFFF if extended else 0x7FF, extended=extended)
                for can_id, extended in self.messages]

    def observe(self, frame, now, state):
        message = self.messages.get((frame.arbitration_id, frame.is_extended_id))
        if (message is None or frame.is_error_frame or frame.is_remote_frame or frame.is_fd
                or frame.dlc != message.length or len(frame.data) != message.length):
            return
        try:
            data = message.decode(frame.data, decode_choices=False)
        except DecodeError:
            return
        if message.name == "STEER":
            value = data[REQUIRED_SIGNALS["STEER"]]
            if finite(value) and 0 <= value <= 255:
                state.steer_sample = (now, value / 255 * 2 - 1)
        elif message.name == "IMU_GYRO":
            yaw = data[SENSOR_MESSAGES["IMU_GYRO"][0][2]]
            if finite(yaw):
                state.yaw_sample = (now, yaw)
        else:
            velocity, azimuth, _, depth = (data[name] for name in SENSOR_MESSAGES["RADAR_TARGET"][0])
            state.observe_radar(now, depth, velocity, azimuth)


def report(writer, stream, state, now, timestamp, advisory=None):
    values = state.snapshot(now)
    missing = [cue for cue in ("curv", "ttc", "can") if not values[cue + "_available"]]
    status = " unavailable=" + ",".join(missing).upper() if missing else ""
    if advisory is not None:
        values.update(advisory.update(now, values["iri"], values["dominant_cue"], len(missing) < 3))
        smoothed = values["iri_smoothed"]
        status += f" IRI_smooth={smoothed:.3f}" if smoothed is not None else " IRI_smooth=NA"
        status += f" advisory={values['advisory_level']}"
    writer.writerow(dict(timestamp=timestamp, **values))
    stream.flush()
    print("rCURV-lite={r_curv:.3f} rTTC={r_ttc:.3f} rCAN={r_can:.3f} "
          "IRI={iri:.3f} {risk_level} dominant={dominant_cue}".format(**values) + status, flush=True)
    if advisory is not None and values["advisory_transition"]:
        print("ADVISORY {advisory_transition} | {advisory_guidance}".format(**values), flush=True)


def run_offline(records, state, emit, stopped):
    """Score persisted decisions in observation order without opening any CAN socket."""
    first = previous = last_emitted = None
    for record in records.read():
        if stopped():
            break
        if previous is not None and record.timestamp < previous:
            raise ValueError("Offline gateway timestamps must be ordered")
        first = record.timestamp if first is None else first
        previous = record.timestamp
        elapsed = previous - first
        state.observe_gateway(elapsed, record)
        if last_emitted is None or elapsed - last_emitted >= state.config.output_interval_seconds:
            emit(elapsed, previous)
            last_emitted = elapsed
    if previous is None:
        raise ValueError("Gateway CSV contains no decisions")
    if previous - first != last_emitted:
        emit(previous - first, previous)


def run_live(bus, telemetry, records, state, emit, stopped, duration):
    started = next_output = time.monotonic()
    deadline = started + duration if duration is not None else float("inf")
    while not stopped() and time.monotonic() < deadline:
        timeout = max(0.0, min(0.05, min(deadline, next_output) - time.monotonic()))
        for index in range(MAX_TELEMETRY_FRAMES_PER_POLL):
            frame = bus.recv(timeout=timeout if index == 0 else 0)
            if frame is None:
                break
            telemetry.observe(frame, time.monotonic(), state)
        rows = list(records.read(MAX_GATEWAY_ROWS_PER_POLL)) if records else ()
        now, wall = time.monotonic(), time.time()
        for record in rows:
            age = wall - record.timestamp
            if 0 <= age < state.config.can.window_seconds:
                state.observe_gateway(now - age, record)
        if now >= next_output:
            emit(now, wall)
            next_output = now + state.config.output_interval_seconds


def open_output(path):
    """Reserve a new CSV, including when two runs request the same name."""
    path.parent.mkdir(parents=True, exist_ok=True)
    candidate = path
    for number in count(2):
        try:
            return candidate, candidate.open("x", newline="", encoding="utf-8")
        except FileExistsError:
            candidate = path.with_name(f"{path.stem}_{number}{path.suffix}")


def run(args):
    config = MonitorConfig.load(args.config)
    state = MonitorState(config)
    advisory = RiskAdvisory(config.iri, config.advisory) if args.advisory else None
    stopped = False

    def stop(signum, frame):
        nonlocal stopped
        stopped = True

    with ExitStack() as stack:
        for signum in (signal.SIGINT, signal.SIGTERM):
            stack.callback(signal.signal, signum, signal.signal(signum, stop))
        records = (GatewayRecords(stack.enter_context(args.gateway_log.open(newline="", encoding="utf-8")))
                   if args.gateway_log else None)
        if not args.offline:
            telemetry = Telemetry(args.dbc)
            validate_virtual_interfaces()
            bus = can.Bus(interface="socketcan", channel=VCAN_CHANNEL, can_filters=telemetry.filters(),
                          receive_own_messages=False, ignore_config=True)
            stack.callback(bus.shutdown)
        output, stream = open_output(args.output)
        stack.enter_context(stream)
        fields = ("timestamp", *state.snapshot(0))
        if advisory is not None:
            fields += ADVISORY_FIELDS
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        print(f"RAIL-inspired IRI monitor source={'recorded gateway decisions' if args.offline else VCAN_CHANNEL} "
              f"output={output}", flush=True)

        def emit(now, timestamp):
            report(writer, stream, state, now, timestamp, advisory)

        if args.offline:
            run_offline(records, state, emit, lambda: stopped)
        else:
            run_live(bus, telemetry, records, state, emit, lambda: stopped, args.duration)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "data/iri_config.json")
    parser.add_argument("--dbc", type=Path, default=ROOT / "data/carla.dbc")
    parser.add_argument("--gateway-log", type=Path, help="Decision CSV from the existing security gateway")
    parser.add_argument("--offline", action="store_true", help="Read a recorded gateway CSV without opening CAN")
    parser.add_argument("--advisory", action="store_true", help="Show smoothed risk and advisory transitions")
    parser.add_argument("--duration", type=float, help="Stop live monitoring after N seconds")
    parser.add_argument("--output", type=Path,
                        help="CSV path; adds a numeric suffix if it exists (default: results/iri/iri_<UTC>.csv)")
    args = parser.parse_args(argv)
    if args.offline and (args.gateway_log is None or args.duration is not None):
        parser.error("--offline requires --gateway-log and cannot be combined with --duration")
    try:
        if args.duration is not None:
            require_positive(args.duration)
        if args.output is None:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
            args.output = ROOT / "results/iri" / f"iri_{stamp}.csv"
        run(args)
    except (OSError, ValueError, TypeError, RuntimeError, csv.Error, subprocess.SubprocessError, can.CanError) as exc:
        print(f"IRI monitor stopped: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
