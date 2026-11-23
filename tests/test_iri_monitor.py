"""Exercise the passive monitor with DBC frames and persisted gateway records."""

import csv
from io import StringIO
from types import SimpleNamespace

import can
import pytest

import iri_monitor_module as cli
from can_network.dbc import load_and_validate


@pytest.fixture
def config():
    return cli.MonitorConfig.load(cli.ROOT / "data/iri_config.json")


@pytest.fixture
def decode(config):
    path = cli.ROOT / "data/carla.dbc"
    database, _ = load_and_validate(path)
    telemetry = cli.Telemetry(path)
    state = cli.MonitorState(config)

    def observe(name, values, when, **options):
        message = database.get_message_by_name(name)
        payload = message.encode(dict(zip((signal.name for signal in message.signals), values)))
        telemetry.observe(can.Message(arbitration_id=message.frame_id, data=payload, is_extended_id=False,
                                      **options), when, state)

    return state, observe


def test_dbc_decoding_preserves_steering_scaling_and_units(decode):
    state, observe = decode
    observe("STEER", [255], 1)
    observe("IMU_GYRO", [0, 0, 30], 1.05)
    sample = state.snapshot(1.1)
    assert (sample["steer"], sample["yaw_rate_deg_s"], sample["r_curv"]) == (1, 30, 0)
    assert sample["curv_available"]
    observe("IMU_GYRO", [0, 0, -35], 1.11, is_fd=True)
    assert state.snapshot(1.12)["yaw_rate_deg_s"] == 30
    observe("IMU_GYRO", [0, 0, -35], 1.14)
    assert state.snapshot(1.15)["r_curv"] == 1
    observe("IMU_GYRO", [0, 0, -35], 1.3)
    assert not state.snapshot(1.3)["curv_available"]
    assert state.snapshot(1.6)["steer"] is None


def test_radar_uses_most_urgent_recent_forward_detection(decode):
    state, observe = decode
    observe("RADAR_TARGET", [-5, 0, 0, 2], 1.0)
    observe("RADAR_TARGET", [-6, 16, 0, 1], 1.01)
    observe("RADAR_TARGET", [-2, 0, 0, 10], 1.15)
    sample = state.snapshot(1.2)
    assert sample["ttc_available"]
    assert sample["r_ttc"] == 1
    assert sample["ttc_seconds"] == 0.4
    assert sample["radar_velocity_m_s"] == -5
    assert state.snapshot(1.55)["ttc_seconds"] == 5
    assert state.snapshot(1.8)["ttc_seconds"] is None
    assert not state.snapshot(1.8)["ttc_available"]


def test_gateway_window_tracks_availability_intensity_and_expiry(config):
    state = cli.MonitorState(config)
    assert not state.snapshot(0)["can_available"]
    state.observe_gateway(0, cli.GatewayRecord(0, "ALLOW", ()))
    assert state.snapshot(0)["can_available"]
    assert state.snapshot(0)["r_can"] == 0
    event = cli.GatewayRecord(0.1, "ALLOW", ("source_denied", "frequency_exceeded"))
    state.observe_gateway(0.1, event)
    assert state.snapshot(0.1)["security_event_count"] == 1
    for index in range(1, 12):
        state.observe_gateway(0.1 + index * 0.01, event)
    sample = state.snapshot(0.3)
    assert sample["r_can"] == 1
    assert sample["dominant_cue"] == "CAN"
    assert sample["risk_level"] == "WARNING"
    assert state.snapshot(2)["r_can"] == 0
    assert not state.snapshot(2)["can_available"]


def test_reader_retries_incomplete_live_csv_row(tmp_path):
    path = tmp_path / "decisions.csv"
    path.write_text("timestamp,action,reasons\n1,ALLOW,")
    with path.open(newline="") as stream:
        records = cli.GatewayRecords(stream)
        assert list(records.read(10)) == []
        with path.open("a") as writer:
            writer.write("frequency_exceeded\n")
        assert list(records.read(10)) == [cli.GatewayRecord(1, "ALLOW", ("frequency_exceeded",))]
        assert list(records.read(10)) == []


def test_offline_reads_only_gateway_decisions_and_keeps_original_file(monkeypatch, tmp_path, capsys):
    def unexpected_network(*args, **kwargs):
        pytest.fail("Offline monitoring must not access CAN")

    monkeypatch.setattr(cli, "validate_virtual_interfaces", unexpected_network)
    monkeypatch.setattr(cli.can, "Bus", unexpected_network)
    events = tmp_path / "decisions.csv"
    content = "timestamp,action,reasons\n100,ALLOW,\n100.5,BLOCK,source_denied\n102,ALLOW,\n"
    events.write_text(content)
    output = tmp_path / "iri.csv"
    args = ["--offline", "--gateway-log", str(events), "--output", str(output)]
    assert cli.main(args) == 0
    with output.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert [row["risk_level"] for row in rows] == ["LOW", "WARNING", "LOW"]
    assert [row["dominant_cue"] for row in rows] == ["NONE", "CAN", "NONE"]
    assert all(row["curv_available"] == row["ttc_available"] == "False" for row in rows)
    assert "unavailable=CURV,TTC" in capsys.readouterr().out
    original_output = output.read_bytes()
    # Each rerun reserves a distinct file and prints its actual destination.
    (tmp_path / "iri_2.csv").write_text("previous run")
    assert cli.main(args) == 0
    assert f"output={tmp_path / 'iri_3.csv'}" in capsys.readouterr().out
    assert (tmp_path / "iri_3.csv").read_bytes() == original_output
    assert (tmp_path / "iri_2.csv").read_text() == "previous run"
    assert output.read_bytes() == original_output
    assert events.read_text() == content


def test_offline_rejects_unrelated_csv_headers():
    with pytest.raises(ValueError, match="gateway CSV"):
        cli.GatewayRecords(StringIO("timestamp,other\n"))


def test_offline_advisory_keeps_instantaneous_scores_and_logs_transitions(tmp_path, capsys):
    decisions = tmp_path / "decisions.csv"
    decisions.write_text("timestamp,action,reasons\n100,ALLOW,\n100.25,BLOCK,source_denied\n"
                         "101,BLOCK,source_denied\n102,BLOCK,source_denied\n104,ALLOW,\n")
    output = tmp_path / "iri.csv"
    assert cli.main(["--offline", "--advisory", "--gateway-log", str(decisions), "--output", str(output)]) == 0
    with output.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert rows[1]["risk_level"] == "WARNING"
    assert rows[1]["advisory_level"] == "LOW"
    assert rows[3]["advisory_transition"] == "LOW->WARNING"
    assert rows[4]["advisory_transition"] == "WARNING->LOW"
    assert "ADVISORY LOW->WARNING | Review recent gateway decisions" in capsys.readouterr().out


def test_live_loop_combines_telemetry_and_recent_gateway_events(monkeypatch, config, decode):
    state, observe = decode
    observe("STEER", [127], 0)
    observe("IMU_GYRO", [0, 0, 50], 0)
    observe("RADAR_TARGET", [-5, 0, 0, 2], 0)
    decisions = cli.GatewayRecords(StringIO("timestamp,action,reasons\n"
                                              "998,BLOCK,invalid_frame\n"
                                              "1000,BLOCK,source_denied\n"))
    clock = [0.0]

    def wait_for_frame(timeout):
        clock[0] += timeout
        return None

    monkeypatch.setattr(cli, "time", SimpleNamespace(monotonic=lambda: clock[0],
                                                     time=lambda: 1000 + clock[0]))
    reports = []
    cli.run_live(SimpleNamespace(recv=wait_for_frame), None, decisions, state,
                 lambda now, wall: reports.append(state.snapshot(now)), lambda: False,
                 config.sensor_max_age_seconds + config.output_interval_seconds / 2)
    assert reports[0]["r_curv"] == reports[0]["r_ttc"] == 1
    assert reports[0]["security_event_count"] == 1
    assert reports[0]["security_event"] == "source_denied"
    assert reports[0]["risk_level"] == "CRITICAL"
    assert not reports[-1]["curv_available"]
    assert not reports[-1]["ttc_available"]
