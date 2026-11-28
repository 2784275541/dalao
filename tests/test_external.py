import asyncio

from dalao.egress import Scope
from dalao.external import build_nmap_argv, nmap_scan, parse_nmap_xml


def make_scope(**overrides) -> Scope:
    base = dict(
        allow_hosts=["127.0.0.1"],
        allow_schemes=["http"],
        allow_private_ranges=True,
        scan_ports=[8000],
    )
    base.update(overrides)
    return Scope(**base)


def test_nmap_argv_shape():
    argv = build_nmap_argv("127.0.0.1", [8000, 8777])
    assert argv[0] == "nmap"
    assert argv[-1] == "127.0.0.1"
    assert "-sT" in argv
    assert "8000,8777" in argv
    assert "-oX" in argv


def test_nmap_argv_has_no_shell_metacharacters():
    argv = build_nmap_argv("127.0.0.1", [8000])
    for part in argv:
        assert not any(ch in part for ch in (";", "|", "&", "`", "$(", "\n"))


def test_parse_nmap_xml_only_open_ports():
    sample = (
        "<nmaprun><host><ports>"
        '<port protocol="tcp" portid="8000"><state state="open"/>'
        '<service name="http" product="uvicorn" version="0.49"/></port>'
        '<port protocol="tcp" portid="22"><state state="closed"/>'
        '<service name="ssh"/></port>'
        "</ports></host></nmaprun>"
    )
    rows = parse_nmap_xml(sample)
    assert len(rows) == 1
    assert rows[0]["port"] == 8000
    assert rows[0]["service"] == "http"
    assert rows[0]["product"] == "uvicorn"


def test_parse_nmap_xml_bad_input_returns_empty():
    assert parse_nmap_xml("<not-nmap/>") == []
    assert parse_nmap_xml("") == []


def test_nmap_scan_refuses_host_outside_scope():
    scope = make_scope()
    run, ports = asyncio.run(nmap_scan(scope, "example.com"))
    assert run.ok is False
    assert "scope 校验" in run.note
    assert ports == []


def test_nmap_scan_refuses_port_outside_scope():
    scope = make_scope(scan_ports=[8000])
    run, ports = asyncio.run(nmap_scan(scope, "127.0.0.1", ports=[22]))
    assert run.ok is False
    assert ports == []


def test_nmap_scan_disabled_when_scan_ports_empty():
    scope = make_scope(scan_ports=[])
    run, ports = asyncio.run(nmap_scan(scope, "127.0.0.1"))
    assert run.ok is False
    assert "scope 校验" in run.note
    assert ports == []
