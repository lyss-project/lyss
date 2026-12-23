# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Mouad Lyaazale. Additional terms (author attribution, names): see NOTICE.
"""MikroTik RouterOS topology: "/ip neighbor print detail" parsing, bridge ports, interface MACs,
multi-MAC resolution, and physical LLDP/CDP links vs MNDP announcements. Synthetic data."""

import pytest

from lyss import collector, inventory, sealed, topology

ROS_NEIGHBORS = """\
 0 interface=sfp-sfpplus1,bridge address=192.0.2.11 mac-address=00:00:5E:00:53:02
    identity="demo-acc-01" platform="Cisco" version="15.2(7)E14"
    interface-name="Gi1/0/27" system-description="Cisco IOS Software, C1000"
    system-caps=bridge,router system-caps-enabled=bridge discovered-by=cdp,lldp
 1 interface=ether2,bridge address4=192.0.2.41 address=fe80::1
    mac-address=AA:BB:CC:DD:EE:03 identity="crs-peer"
    interface-name="bridgeLocal/ether3" system-caps-enabled=bridge,wlan,telephone,router,unknown
    discovered-by=lldp
 2 interface=ether5 address=192.0.2.55 mac-address=00:11:22:33:44:55
    identity="mndp-only" discovered-by=mndp
""".splitlines()


def _write_device(device, config="", state=""):
    cfg_path, state_path = collector.config_paths(device)
    if config:
        sealed.write_text(cfg_path, config)
    if state:
        sealed.write_text(state_path, state)


def _add_device(data_dir, device_id, host, vendor, config="", state=""):
    inventory.save_device({"id": device_id, "host": host, "port": "22", "vendor": vendor,
                           "username": "ro", "via_jump": False}, "fictitious-pw")
    device = inventory.get_device(device_id)
    _write_device(device, config, state)
    return device


def test_routeros_bridges_from_state():
    state = {"/interface bridge port print terse": [
        "0 interface=sfp-sfpplus1 bridge=bridge edge=auto pvid=1",
        "1 interface=ether1 bridge=bridge-local edge=auto pvid=20",
        "2 interface=ether2 bridge=bridge edge=auto pvid=30",
    ]}
    assert topology._routeros_bridges(state) == {"bridge", "bridge-local"}
    assert topology._routeros_bridges({}) == set()


def test_parse_routeros_neighbors_wrapped_records():
    rows = topology.parse_routeros_neighbors(ROS_NEIGHBORS, {"bridge"})
    assert len(rows) == 3
    assert rows[0] == {
        "protocol": "lldp", "local_port": "sfp-sfpplus1", "remote_port": "gi1/0/27",
        "chassis": "00:00:5e:00:53:02", "sysname": "demo-acc-01", "name": "demo-acc-01",
        "platform": "Cisco IOS Software, C1000", "version": "15.2(7)E14",
        "caps": "B", "ips": ["192.0.2.11"], "physical": True,
    }
    assert rows[1] == {
        "protocol": "lldp", "local_port": "ether2", "remote_port": "ether3",
        "chassis": "aa:bb:cc:dd:ee:03", "sysname": "crs-peer", "name": "crs-peer",
        "platform": "", "version": "", "caps": "B, W, T, R",
        "ips": ["192.0.2.41"], "physical": True,
    }
    assert rows[2] == {
        "protocol": "mndp", "local_port": "ether5", "remote_port": "",
        "chassis": "00:11:22:33:44:55", "sysname": "mndp-only", "name": "mndp-only",
        "platform": "", "version": "", "caps": "", "ips": ["192.0.2.55"], "physical": False,
    }


@pytest.mark.parametrize("discovered, extra, protocol, physical", [
    ("lldp", "", "lldp", True),
    ("cdp", "system-caps-enabled=bridge", "cdp", True),
    ("cdp", 'system-description="MikroTik CRS326"', "cdp", True),
    ("cdp", "", "cdp", False),
    ("cdp,mndp", "", "cdp", False),
    ("cdp,mndp", "system-caps-enabled=router", "cdp", True),
    ("mndp", "system-caps-enabled=bridge", "mndp", False),
    ("mndp,lldp", "", "lldp", True),
])
def test_routeros_physical_link_classification(discovered, extra, protocol, physical):
    lines = [f" 0 interface=ether1 {extra} discovered-by={discovered}"]
    rows = topology.parse_routeros_neighbors(lines)
    assert len(rows) == 1
    assert rows[0]["protocol"] == protocol and rows[0]["physical"] is physical


def test_parse_routeros_neighbors_fallbacks_and_noise():
    lines = """\
    Flags: I - inactive
 0 interface=ether1,bridge address=192.0.2.9/24 address4=192.0.2.9
    address=not-an-ip address4=192.0.2.9 mac-address=aa:bb:cc:dd:ee:ff
    interface-name="bridge/ether2" platform="MikroTik"
    system-caps=bridge,router discovered-by=lldp
continuation without keys
 1 interface=ether3 address=192.0.2.60 address4=192.0.2.60 mac-address=not-a-mac
    interface-name="Ethernet1/2" system-description="RouterOS 7.24.1 (stable) foo=bar"
    discovered-by=mndp
""".splitlines()
    rows = topology.parse_routeros_neighbors(lines, {"bridge"})
    assert len(rows) == 2
    assert rows[0]["local_port"] == "ether1"
    assert rows[0]["remote_port"] == "ether2"
    assert rows[0]["platform"] == "MikroTik"
    assert rows[0]["caps"] == "B, R"          # system-caps used when system-caps-enabled is absent
    assert rows[0]["ips"] == ["192.0.2.9"]    # CIDR and duplicate / invalid addresses rejected
    assert rows[1]["local_port"] == "ether3"
    assert rows[1]["remote_port"] == "ethernet1/2"
    assert rows[1]["platform"] == "RouterOS 7.24.1 (stable) foo=bar"
    assert rows[1]["chassis"] == ""
    assert rows[1]["physical"] is False
    # without a bridge list, the first announced interface wins; if all are bridges, it is still used
    assert topology.parse_routeros_neighbors([" 0 interface=ether1,bridge discovered-by=lldp"])[0]["local_port"] == "ether1"
    assert topology.parse_routeros_neighbors([" 0 interface=ether1,bridge discovered-by=lldp"],
                                             {"ether1", "bridge"})[0]["local_port"] == "ether1"


def test_routeros_records_without_a_protocol_are_ignored():
    assert topology.parse_routeros_neighbors([
        " 0 interface=ether1 mac-address=00:11:22:33:44:55 system-caps-enabled=bridge",
        " 1 interface=ether2 discovered-by=",
    ]) == []


def test_identity_collects_routeros_interface_macs_and_neighbors(data_dir):
    state = ("===== /interface bridge port print terse =====\n"
             "0 interface=ether1 bridge=bridge edge=auto\n"
             "===== /interface ethernet print terse =====\n"
             " 0 R name=ether1 default-name=ether1 mtu=1500 mac-address=AA:BB:CC:DD:EE:01\n"
             " 1 R name=ether2 default-name=ether2 mtu=1500 mac-address=AA:BB:CC:DD:EE:02\n"
             "===== /ip neighbor print detail =====\n" + "\n".join(ROS_NEIGHBORS) + "\n"
             " 3 interface=bridge,ether2 address=192.0.2.60 mac-address=00:11:22:33:44:66\n"
             "   identity=\"bridge-first\" interface-name=\"ether4\" discovered-by=lldp\n")
    device = _add_device(data_dir, "mt-core", "192.0.2.40", "mikrotik",
                         '/system identity set name=mt-core\n', state)
    ident = topology._identity(device)
    assert ident["hostname"] == "mt-core"
    assert ident["macs"] == {"aabbccddee01", "aabbccddee02"}
    assert ident["mac"] in ident["macs"]
    assert len(ident["details"]) == 4                    # details keep MNDP for discovery
    assert [(r["name"], r["local_port"], r["remote_port"]) for r in ident["neighbors"]] == [
        ("demo-acc-01", "sfp-sfpplus1", "gi1/0/27"),
        ("crs-peer", "ether2", "ether3"),
        ("bridge-first", "ether2", "ether4"),            # "bridge" dropped from "bridge,ether2"
    ]
    assert all(r["sysname"] == r["name"] for r in ident["neighbors"])


def test_identity_without_routeros_macs_or_neighbors(data_dir):
    device = _add_device(data_dir, "mt-empty", "192.0.2.42", "mikrotik",
                         '/system identity set name=mt-empty\n',
                         "===== /interface ethernet print terse =====\n"
                         " 0 R name=ether1 default-name=ether1 mtu=1500\n")
    ident = topology._identity(device)
    assert ident["hostname"] == "mt-empty"
    assert ident["mac"] is None and ident["macs"] == set()
    assert ident["neighbors"] == [] and ident["details"] == []


def test_other_vendors_keep_system_mac_in_macs_set_and_skip_routeros_state(data_dir):
    state = ("===== show system =====\n"
             "      System MAC Address: AA:BB:CC:DD:EE:10\n"
             "===== /ip neighbor print detail =====\n" + "\n".join(ROS_NEIGHBORS) + "\n")
    device = _add_device(data_dir, "sw-acc", "192.0.2.11", "cisco_ios",
                         "hostname sw-acc\n", state)
    ident = topology._identity(device)
    assert ident["mac"] == "aabbccddee10"
    assert ident["macs"] == {"aabbccddee10"}
    assert ident["details"] == [] and ident["neighbors"] == []


def test_build_resolves_routeros_neighbors_by_any_interface_mac(data_dir):
    _add_device(data_dir, "mt-core", "192.0.2.40", "mikrotik",
                "/system identity set name=mt-core\n",
                "===== /interface ethernet print terse =====\n"
                " 0 R name=ether1 mac-address=AA:BB:CC:DD:EE:01\n"
                " 1 R name=ether2 mac-address=AA:BB:CC:DD:EE:02\n"
                "===== /interface bridge port print terse =====\n"
                "0 interface=ether1 bridge=bridge\n"
                "===== /ip neighbor print detail =====\n"
                " 0 interface=ether1,bridge address=192.0.2.11 mac-address=11:22:33:44:55:02\n"
                "   identity=\"mt-peer\" interface-name=\"Gi1/0/2\" system-caps-enabled=bridge\n"
                "   discovered-by=cdp,lldp\n"
                " 1 interface=ether2 address=192.0.2.50 mac-address=00:11:22:33:44:55\n"
                "   identity=\"sw-mgmt\" discovered-by=mndp\n")
    # mt-peer is announced by its second interface MAC, not by its primary one
    _add_device(data_dir, "mt-peer", "192.0.2.11", "mikrotik",
                "/system identity set name=mt-peer\n",
                "===== /interface ethernet print terse =====\n"
                " 0 R name=ether1 mac-address=11:22:33:44:55:01\n"
                " 1 R name=ether2 mac-address=11:22:33:44:55:02\n"
                "===== show system =====\n"
                "      System MAC Address: 11:22:33:44:55:01\n")
    assert topology._identity(inventory.get_device("mt-peer"))["mac"] == "112233445501"
    _add_device(data_dir, "sw-mgmt", "192.0.2.50", "cisco_ios",
                "hostname sw-mgmt\n",
                "===== show system =====\n      System MAC Address: 00:11:22:33:44:55\n")

    graph = topology.build()
    assert {n["id"] for n in graph["nodes"]} == {"mt-core", "mt-peer", "sw-mgmt"}
    assert {(e["a"], e["b"]): e["ports"] for e in graph["edges"]} == {
        ("mt-core", "mt-peer"): [{"a_port": "ether1", "b_port": "gi1/0/2", "confirmed": False}],
    }
