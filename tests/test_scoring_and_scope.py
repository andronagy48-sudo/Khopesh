"""Tests for the posture score, policy separation, and default scan scope."""

from __future__ import annotations

from pathlib import Path

from khopesh.engines.sca_engine import parse_dependencies, scan_dependencies_sca
from khopesh.models import EngineCategory, Finding, ScanReport, Severity
from khopesh.orchestrator import run_scan


def _report(findings: list[Finding], files: int = 50, size_units: int | None = None) -> ScanReport:
    return ScanReport(
        target_path=".",
        scanned_at="2026-01-01T00:00:00Z",
        duration_seconds=0.1,
        files_scanned=files,
        findings=findings,
        score_size_units=size_units,
    )


def _finding(severity: Severity, rule: str = "KHOPESH-TEST-001", policy: bool = False, line: int = 1) -> Finding:
    return Finding(
        rule_id=rule,
        title="t",
        severity=severity,
        category=EngineCategory.SAST,
        file_path="app.py",
        line=line,
        description="d",
        remediation="r",
        policy=policy,
    )


def test_clean_report_scores_100_grade_a() -> None:
    report = _report([])
    assert report.security_score == 100
    assert report.grade == "A"


def test_policy_findings_never_dominate_the_score() -> None:
    """18 unpinned requirements used to drive a clean library to 0/100."""
    policy_only = [_report([_finding(Severity.LOW, policy=True, line=i) for i in range(1, 19)])]
    assert policy_only[0].policy_count == 18
    assert policy_only[0].scored_findings == []
    assert policy_only[0].security_score >= 90
    assert policy_only[0].grade == "A"


def test_score_is_normalized_by_project_size() -> None:
    findings = [_finding(Severity.MEDIUM, line=i) for i in range(1, 6)]
    small = _report(list(findings), files=20)
    large = _report(list(findings), files=2000)
    assert small.security_score < large.security_score
    assert large.grade in {"A", "B"}


def test_critical_and_high_findings_cap_the_score() -> None:
    critical = _report([_finding(Severity.CRITICAL)], files=5000)
    high = _report([_finding(Severity.HIGH)], files=5000)
    assert critical.security_score <= 55
    assert critical.grade in {"D", "F"}
    assert high.security_score <= 80
    assert high.grade != "A"


def test_grade_thresholds() -> None:
    assert _report([]).grade == "A"
    assert _report([_finding(Severity.MEDIUM)], files=5000).grade in {"A", "B"}
    assert _report([_finding(Severity.CRITICAL), _finding(Severity.CRITICAL, line=2)]).grade in {"D", "F"}


def test_score_never_leaves_range() -> None:
    many = [_finding(Severity.CRITICAL, line=i) for i in range(1, 60)]
    score = _report(many, files=1).security_score
    assert 0 <= score <= 100


def test_test_and_example_dirs_are_skipped_by_default(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text(
        "import os\n\ndef run(cmd: str) -> None:\n    os.system(cmd)\n",
        encoding="utf-8",
    )
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_app.py").write_text(
        "import pickle\n\ndef test_roundtrip(payload: bytes) -> None:\n    pickle.loads(payload)\n",
        encoding="utf-8",
    )

    default_report = run_scan(tmp_path, offline=True)
    assert {f.file_path for f in default_report.findings} == {"src/app.py"}
    assert any("--include-tests" in w for w in default_report.warnings)

    full_report = run_scan(tmp_path, offline=True, include_tests=True)
    assert {f.file_path for f in full_report.findings} == {"src/app.py", "tests/test_app.py"}
    assert full_report.files_scanned > default_report.files_scanned


def test_config_loading_exec_of_a_compiled_file_is_not_reported(tmp_path: Path) -> None:
    """`exec(compile(f.read(), ...))` loads a config file the operator chose.

    The data-flow engine reports `eval`/`exec` only when a string of external data
    reaches it. Here the argument is a code object built from a local file, so there
    is no string-to-code path to report (docs/taint.md, "Compiled code objects").
    """
    cfg = tmp_path / "loader.py"
    cfg.write_text(
        "def load_config(path: str) -> None:\n"
        "    with open(path) as f:\n"
        "        exec(compile(f.read(), path, 'exec'), {})\n",
        encoding="utf-8",
    )
    report = run_scan(cfg, offline=True)
    assert [f for f in report.findings if f.rule_id == "KHOPESH-SAST-001"] == []


def test_exec_of_a_request_string_is_reported_as_critical(tmp_path: Path) -> None:
    cfg = tmp_path / "webhook.py"
    cfg.write_text(
        "from flask import request\n"
        "def run() -> None:\n"
        "    exec(request.args['code'])\n",
        encoding="utf-8",
    )
    report = run_scan(cfg, offline=True)
    exec_findings = [f for f in report.findings if f.rule_id == "KHOPESH-SAST-001"]
    assert len(exec_findings) == 1
    assert exec_findings[0].severity == Severity.CRITICAL
    assert exec_findings[0].dataflow


def test_lockfile_findings_point_at_the_package_block(tmp_path: Path) -> None:
    lock = tmp_path / "uv.lock"
    lock.write_text(
        'version = 1\n\n[[package]]\nname = "aiohttp"\nversion = "3.9.1"\n\n'
        '[[package]]\nname = "pyyaml"\nversion = "5.3.1"\n',
        encoding="utf-8",
    )
    deps = parse_dependencies(lock, "uv.lock")
    pyyaml = next(d for d in deps if d.name == "pyyaml")
    assert pyyaml.line == 8
    findings = scan_dependencies_sca(deps, offline=True)
    assert all(f.line != 1 for f in findings)


def test_medium_finding_keeps_a_report_out_of_grade_a() -> None:
    """One MEDIUM must show in the score even in a huge project (it used to vanish)."""
    report = _report([_finding(Severity.MEDIUM)], files=5000)
    assert report.security_score <= 89
    assert report.grade == "B"
    # A LOW finding is still allowed to average away in a large project.
    assert _report([_finding(Severity.LOW)], files=5000).grade == "A"


def test_network_scan_damps_by_host_count_not_by_probe_count() -> None:
    """/24 at 55 ports = 13,970 probes: damping by probe count erased the penalty."""
    lows = [_finding(Severity.LOW, line=i) for i in range(1, 21)]
    by_probes = _report(lows, files=13970)
    assert by_probes.security_score == 99  # 20 findings cost 1 point: the old, wrong answer

    by_hosts = _report(lows, files=13970, size_units=254)
    assert by_hosts.score_size_units == 254
    assert by_hosts.security_score == 94  # same 20 findings over 254 hosts

    # Damping can be switched off entirely with 0.
    assert _report(lows, files=13970, size_units=0).security_score == 80
