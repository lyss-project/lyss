# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Mouad Lyaazale. Additional terms (author attribution, names): see NOTICE.
"""Specification 1.0.0-rc.2: the changes that follow the first review comments (@jaba0x, SwitchDesk
discussion #29). LYSS-ACC-010 judges how long a port has had no link, not one reading."""

from datetime import date, datetime, timedelta

import pytest

from conftest import case_names, load_case
from lyss import history, inventory, scan
from lyss.config import parse
from lyss.engine import audit, down_ports, load_adapter, load_spec, unused_ports_verdict

TODAY = date(2026, 12, 7)


def _control(control_id):
    return next(c for c in load_spec()["controls"] if c["id"] == control_id)


def test_the_three_controls_say_what_the_review_asked():
    acc010, acc024, mgmt003 = _control("LYSS-ACC-010"), _control("LYSS-ACC-024"), _control("LYSS-MGMT-003")
    assert acc010["parameters"] == {"unused_days": 30} and acc010["level"] == 2
    assert "unused_days" in acc010["statement"] and "Unknown if" in acc010["test_procedure"]
    assert "negotiates over LLDP the power" in acc024["statement"] and acc024["level"] == 3
    assert "only redirects to HTTPS" in mgmt003["test_procedure"] and mgmt003["level"] == 1


# ---------------- the verdict ----------------

def test_one_reading_cannot_tell_an_unused_port():
    verdict, evidence = unused_ports_verdict({"gi1/0/5", "gi1/0/7"}, None, 30, TODAY)
    assert verdict == "unknown" and "2 enabled port(s) without a link" in evidence[0]


@pytest.mark.parametrize("watched, down_for, expected", [
    (60, 5, "pass"),        # a PC switched off this week
    (60, 29, "pass"),
    (60, 30, "fail"),       # no link for 30 days: unused
    (60, 45, "fail"),
    (10, 10, "unknown"),    # without a link since LYSS started watching, 10 days ago: could be older
    (45, 45, "fail"),       # watched long enough: decided
    (10, 3, "pass"),        # LYSS saw it with a link 3 days ago
])
def test_how_long_decides(watched, down_for, expected):
    watch = {"watched_since": (TODAY - timedelta(days=watched)).isoformat(),
             "since": {"gi1/0/5": (TODAY - timedelta(days=down_for)).isoformat()}}
    verdict, evidence = unused_ports_verdict({"gi1/0/5"}, watch, 30, TODAY)
    assert verdict == expected, evidence
    if expected == "fail":
        assert f"({down_for} days)" in evidence[1] and "gi1/0/5" in evidence[1]


def test_the_number_of_days_is_the_parameter_of_the_control():
    watch = {"watched_since": (TODAY - timedelta(days=90)).isoformat(),
             "since": {"1": (TODAY - timedelta(days=20)).isoformat()}}
    assert unused_ports_verdict({"1"}, watch, 30, TODAY)[0] == "pass"
    assert unused_ports_verdict({"1"}, watch, 14, TODAY)[0] == "fail"


# ---------------- every platform ----------------

@pytest.mark.parametrize("name", [n for n in case_names() if n.endswith("-weak")])
def test_every_platform_lists_its_ports_without_a_link(name):
    """The same ports as before rc.2 are found; what changed is that time decides."""
    case = load_case(name)
    check = load_adapter(case["vendor"])["checks"]["LYSS-ACC-010"]
    down = down_ports(parse(case["config"], case["state"], case["vendor"]), check)
    assert down, name
    by_id = lambda findings: {f.control_id: f for f in findings}
    alone = by_id(audit(case["config"], case["vendor"], 2, case["state"]))["LYSS-ACC-010"]
    assert alone.verdict == "unknown" and "one reading" in alone.evidence[1] and "scan to scan" in alone.note
    recent = {"ports": {"watched_since": "2026-01-01", "since": {p: date.today().isoformat() for p in down}}}
    assert by_id(audit(case["config"], case["vendor"], 2, case["state"], recent))["LYSS-ACC-010"].verdict == "pass"
    old = {"ports": {"watched_since": "2026-01-01", "since": {p: "2026-01-01" for p in down}}}
    failed = by_id(audit(case["config"], case["vendor"], 2, case["state"], old))["LYSS-ACC-010"]
    assert failed.verdict == "fail" and failed.remediation


def test_without_the_device_state_nothing_is_guessed():
    case = load_case("ios-weak")
    assert down_ports(parse(case["config"], "", "cisco_ios"), load_adapter("cisco_ios")["checks"]["LYSS-ACC-010"]) is None
    assert {f.control_id: f.verdict for f in audit(case["config"], "cisco_ios", 2, "")}["LYSS-ACC-010"] == "unknown"


def test_a_switch_whose_enabled_ports_all_have_a_link_passes_at_once():
    case = load_case("ios-hardened")
    assert {f.control_id: f.verdict for f in audit(case["config"], "cisco_ios", 2, case["state"])}["LYSS-ACC-010"] == "pass"


# ---------------- what LYSS remembers between scans ----------------

def test_ports_are_watched_from_scan_to_scan(data_dir):
    day = lambda n: datetime(2026, 11, 1, 9, 30) + timedelta(days=n)
    first = history.watch_ports("demo-sw-01", {"gi1/0/5", "gi1/0/7"}, day(0))
    assert first["watched_since"] == "2026-11-01" and first["since"] == {"gi1/0/5": "2026-11-01", "gi1/0/7": "2026-11-01"}
    second = history.watch_ports("demo-sw-01", {"gi1/0/5", "gi1/0/9"}, day(3))       # 7 has a link again, 9 lost it
    assert second["since"] == {"gi1/0/5": "2026-11-01", "gi1/0/9": "2026-11-04"} and second["watched_since"] == "2026-11-01"
    third = history.watch_ports("demo-sw-01", {"gi1/0/5", "gi1/0/7"}, day(6))        # 7 down again: counted from now
    assert third["since"] == {"gi1/0/5": "2026-11-01", "gi1/0/7": "2026-11-07"}


def test_after_a_long_silence_the_watch_starts_again(data_dir):
    """Nothing proves that a port stayed without a link while LYSS was not looking."""
    history.watch_ports("demo-sw-01", {"gi1/0/5"}, datetime(2026, 9, 1, 9, 0))
    later = history.watch_ports("demo-sw-01", {"gi1/0/5"}, datetime(2026, 11, 1, 9, 0))
    assert later["watched_since"] == "2026-11-01" and later["since"] == {"gi1/0/5": "2026-11-01"}
    assert unused_ports_verdict({"gi1/0/5"}, later, 30, date(2026, 11, 2))[0] == "unknown"


def test_a_scan_feeds_the_watch_and_time_turns_unknown_into_a_verdict(data_dir, monkeypatch):
    case = load_case("ios-weak")
    inventory.save_device({"id": "demo-sw-01", "host": "192.0.2.10", "port": "22", "vendor": "cisco_ios",
                           "username": "lyss", "via_jump": False}, "fictitious-pw")
    device = inventory.get_device("demo-sw-01")
    from lyss import collector
    cfg, state = collector.config_paths(device)
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(case["config"], encoding="utf-8")
    state.write_text(case["state"], encoding="utf-8")
    verdict = lambda result: next(f["verdict"] for f in result["findings"] if f["control_id"] == "LYSS-ACC-010")

    assert verdict(scan.audit_device(device, "schedule")) == "unknown"            # first scan: watching starts
    path = history._dir("demo-sw-01") / "ports.json"
    assert inventory._read(path, {})["watched_since"] == date.today().isoformat()

    # daily scans; the engine reads the real date, so the watch is moved back in time instead
    watch = inventory._read(path, {})
    long_ago = (date.today() - timedelta(days=40)).isoformat()
    inventory._write(path, {"watched_since": long_ago, "last": datetime.now().replace(microsecond=0).isoformat(),
                            "since": {p: long_ago for p in watch["since"]}})
    assert verdict(scan.audit_device(device, "schedule")) == "fail"               # 40 days without a link

    recent = (date.today() - timedelta(days=4)).isoformat()
    inventory._write(path, {"watched_since": long_ago, "last": datetime.now().replace(microsecond=0).isoformat(),
                            "since": {p: recent for p in watch["since"]}})
    assert verdict(scan.audit_device(device, "schedule")) == "pass"               # they had a link 4 days ago
