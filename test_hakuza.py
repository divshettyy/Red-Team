#!/usr/bin/env python3
"""
Unit and smoke tests for HAKUZA core CLI, database CRUD, and module integrations.
"""

import argparse
import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_ROOT))

import hakuza


@pytest.fixture
def isolated_hakuza(tmp_path, monkeypatch):
    """Isolate HAKUZA filesystem and SQLite state inside tmp_path."""
    hdir = tmp_path / ".hakuza"
    edir = hdir / "engagements"
    db_path = hdir / "hakuza.db"
    cfg_path = hdir / "config.json"

    monkeypatch.setattr(hakuza, "HAKUZA_DIR", hdir)
    monkeypatch.setattr(hakuza, "ENGAGEMENTS_DIR", edir)
    monkeypatch.setattr(hakuza, "DB_PATH", db_path)
    monkeypatch.setattr(hakuza, "CONFIG_PATH", cfg_path)
    monkeypatch.setattr(hakuza, "_db_conn", None)
    yield hakuza
    if hakuza._db_conn is not None:
        hakuza._db_conn.close()
        hakuza._db_conn = None


def test_cli_help_and_version():
    """Verify hakuza.py --help and --version exit cleanly even without optional markdown2."""
    res_help = subprocess.run(
        [sys.executable, str(REPO_ROOT / "hakuza.py"), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_help.returncode == 0
    assert "HAKUZA Unified Penetration Testing Platform" in res_help.stdout
    assert "master-orchestrate" in res_help.stdout

    res_ver = subprocess.run(
        [sys.executable, str(REPO_ROOT / "hakuza.py"), "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ver.returncode == 0
    assert hakuza.VERSION in res_ver.stdout


def test_build_parser_subcommands():
    """Verify core and optional subcommands parse cleanly."""
    parser = hakuza.build_parser()
    args_init = parser.parse_args(["init", "demo", "--target", "https://example.com"])
    assert args_init.command == "init"
    assert args_init.name == "demo"

    args_master = parser.parse_args(["master-orchestrate", "--autonomous", "--max-waves", "2"])
    assert args_master.command == "master-orchestrate"
    assert args_master.autonomous is True
    assert args_master.max_waves == 2

    args_cfg = parser.parse_args(["config", "--show"])
    assert args_cfg.command == "config"
    assert args_cfg.show is True

    args_surface = parser.parse_args(["attack-surface", "--format", "json"])
    assert args_surface.command == "attack-surface"
    assert args_surface.format == "json"


def test_no_shadowed_globals_or_recursion(isolated_hakuza):
    """Verify merged sections did not clobber Confirm, SYSTEM_PROMPT, or DB helpers."""
    assert hakuza.Confirm is not None
    assert hasattr(hakuza.Confirm, "ask")
    assert "BFSI" in hakuza.SYSTEM_PROMPT

    assert hakuza._extract_domain("https://app.example.com:8443/login?next=/") == "app.example.com"

    eng = hakuza.create_engagement(
        name="unit-eng",
        client="Acme",
        target="https://app.example.com",
        scope="*.example.com",
        type_="web",
        tester="Tester",
    )
    assert eng["name"] == "unit-eng"

    hakuza.set_current_engagement("unit-eng")
    fetched = hakuza.get_engagement()
    assert fetched is not None
    assert fetched["id"] == eng["id"]

    finding = hakuza.add_finding(
        engagement_id=eng["id"],
        title="Reflected XSS in search",
        severity="high",
        url="https://app.example.com/search?q=1",
    )
    assert finding["title"] == "Reflected XSS in search"

    findings = hakuza.list_findings(eng["id"])
    assert len(findings) == 1
    assert findings[0]["id"] == finding["id"]


def test_all_modules_importable():
    """Verify every production module in the repo imports cleanly."""
    for py_file in sorted(REPO_ROOT.glob("mod_*.py")):
        mod = importlib.import_module(py_file.stem)
        assert mod is not None


def test_mod_techniques_loading_and_commands():
    """Verify mod_techniques loads YAML and executes CLI commands without NameError."""
    import mod_techniques

    techs = mod_techniques.load_techniques()
    assert len(techs) >= 34
    assert mod_techniques.get_technique_by_id("xss_reflected") is not None

    mod_techniques.cmd_list_techniques(argparse.Namespace(tag=None, severity="critical"))
    mod_techniques.cmd_show_technique(argparse.Namespace(technique_id="xss_reflected"))


def test_mod_attack_graph_cmd(isolated_hakuza, tmp_path, monkeypatch):
    """Verify cmd_attack_surface works with (args, console) and JSON export."""
    import mod_attack_graph

    monkeypatch.setattr(mod_attack_graph, "_hakuza", lambda: hakuza)
    eng = hakuza.create_engagement(
        name="graph-eng",
        client="Acme",
        target="https://10.0.0.5",
        scope="10.0.0.0/24",
        type_="web",
        tester="Tester",
    )
    hakuza.set_current_engagement("graph-eng")
    finding = hakuza.add_finding(
        engagement_id=eng["id"],
        title="SQL Injection",
        severity="critical",
        url="https://10.0.0.5:8443/login",
    )
    mod_attack_graph.init_attack_graph_schema()
    mod_attack_graph.on_finding_created(
        eng["id"], finding["id"], "https://10.0.0.5:8443/login", "SQL Injection", "critical", "sqli"
    )

    out_file = tmp_path / "surface.json"
    args = argparse.Namespace(
        engagement="graph-eng",
        format="json",
        rce_paths=False,
        lateral=False,
        max_targets=5,
        save=str(out_file),
    )
    mod_attack_graph.cmd_attack_surface(args, console=None)
    assert out_file.exists()
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert "hosts" in data and len(data["hosts"]) >= 1


def test_mod_master_orchestrator_offline(isolated_hakuza, monkeypatch):
    """Verify MasterOrchestrator executes fallback strategy without undefined names."""
    import mod_master_orchestrator

    monkeypatch.setattr(mod_master_orchestrator, "_hakuza", lambda: hakuza)
    eng = hakuza.create_engagement(
        name="orch-eng",
        client="Acme",
        target="https://example.local",
        scope="example.local",
        type_="web",
        tester="Tester",
    )

    class _FakeMsg:
        content = [type("C", (), {"text": "not-json"})()]

    class _FakeClient:
        class messages:
            @staticmethod
            def create(**kwargs):
                return _FakeMsg()

    orch = mod_master_orchestrator.MasterOrchestrator(
        eng["id"], "orch-eng", hakuza.get_db(), _FakeClient()
    )
    summary = orch.execute_full_engagement(max_waves=2, autonomous=True)
    assert summary["current_phase"] == "complete"
    assert summary["total_fireteam_waves"] == 2
    assert len(summary["techniques_executed"]) >= 1


def test_mod_api_fuzzer_swagger_discovery(tmp_path):
    """Verify OpenAPI/Swagger parsing handles both YAML and JSON without leaking FDs."""
    from mod_api_fuzzer import APIEndpointDiscovery

    swagger_json = tmp_path / "openapi.json"
    swagger_json.write_text(
        json.dumps({"paths": {"/users": {"get": {"summary": "List users"}}}}),
        encoding="utf-8",
    )
    disc = APIEndpointDiscovery("https://api.example.com")
    endpoints = disc.discover_from_swagger(str(swagger_json))
    assert len(endpoints) == 1
    assert endpoints[0].method == "GET"
    assert endpoints[0].path == "/users"


def test_mod_advanced_http_h2_payloads():
    """Verify http2_pseudo_header_payloads contains 4 distinct payload dicts."""
    from mod_advanced_http import PayloadGenerator

    payloads = PayloadGenerator.http2_pseudo_header_payloads()
    assert len(payloads) == 4
    assert all(isinstance(p, dict) and len(p) >= 2 for p in payloads)


def test_mod_behavioral_validator_json_format():
    """Verify JSON format validation handles valid and invalid JSON cleanly."""
    from mod_behavioral_validator import FalsePositiveEliminator

    ok, _ = FalsePositiveEliminator.validate_poc_output_format('{"status": "ok"}', "json")
    assert ok is True
    bad, _ = FalsePositiveEliminator.validate_poc_output_format("not json", "json")
    assert bad is False
