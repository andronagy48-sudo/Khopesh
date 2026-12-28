"""JavaScript/TypeScript data-flow taint (optional tree-sitter extra)."""

from __future__ import annotations

from pathlib import Path

import pytest

from khopesh.engines import js_taint
from khopesh.engines.js_taint import JS_TAINT_RULE_IDS, analyze_js_file, tree_sitter_available
from khopesh.engines.sast_engine import scan_file_sast

pytestmark = pytest.mark.skipif(not tree_sitter_available(), reason="optional [js] extra is not installed")

APP = """
const express = require('express');
const app = express();
const cp = require('child_process');

function run(cmd) {
  return cp.exec(cmd);
}

app.get('/run', (req, res) => {
  const q = req.query.cmd;
  eval(q);
  run(req.body.shell);
  document.getElementById('out').innerHTML = req.params.name;
});

app.get('/safe', (req, res) => {
  const n = parseInt(req.query.n, 10);
  eval(n);
  eval('1 + 1');
  res.send('ok');
});

function fromEnv() {
  eval(process.env.CONFIG_SCRIPT);
}
"""


def _scan(tmp_path: Path, source: str, include_weak: bool = True) -> list:
    path = tmp_path / "app.js"
    path.write_text(source, encoding="utf-8")
    return analyze_js_file(path, "app.js", source, include_weak=include_weak)


def test_request_data_to_eval_is_reported_with_a_path(tmp_path: Path) -> None:
    findings = [f for f in _scan(tmp_path, APP) if f.rule_id == "KHOPESH-SAST-102" and not f.weak]
    assert len(findings) == 1
    finding = findings[0]
    assert finding.confidence == "HIGH"
    kinds = [step["kind"] for step in finding.dataflow]
    assert kinds[0] == "source" and kinds[-1] == "sink"
    assert finding.dataflow[0]["label"] == "req.query.cmd"
    assert finding.dataflow[0]["line"] == 11
    assert finding.line == 12


def test_sanitized_and_static_arguments_are_not_reported(tmp_path: Path) -> None:
    findings = _scan(tmp_path, APP)
    lines = {f.line for f in findings if f.rule_id == "KHOPESH-SAST-102"}
    assert 16 not in lines  # eval(parseInt(req.query.n, 10))
    assert 17 not in lines  # eval('1 + 1')


def test_inter_procedural_command_injection_names_the_caller(tmp_path: Path) -> None:
    findings = [f for f in _scan(tmp_path, APP) if f.rule_id == "KHOPESH-SAST-103"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding.line == 7  # the sink inside run()
    labels = [step["label"] for step in finding.dataflow]
    assert labels[0] == "req.body.shell"
    assert "run()" in labels


def test_inner_html_assignment_is_reported(tmp_path: Path) -> None:
    findings = [f for f in _scan(tmp_path, APP) if f.rule_id == "KHOPESH-SAST-101"]
    assert len(findings) == 1
    assert findings[0].line == 14


def test_environment_source_is_weak_and_hidden_by_flag(tmp_path: Path) -> None:
    weak = [f for f in _scan(tmp_path, APP) if f.weak]
    assert [f.line for f in weak] == [25]
    assert weak[0].confidence == "LOW"
    assert [f for f in _scan(tmp_path, APP, include_weak=False) if f.weak] == []


def test_no_duplicate_findings_for_the_same_sink(tmp_path: Path) -> None:
    findings = _scan(tmp_path, APP)
    keys = [(f.rule_id, f.line) for f in findings]
    assert len(keys) == len(set(keys))


def test_pattern_rules_do_not_double_report_the_flow_sinks(tmp_path: Path) -> None:
    path = tmp_path / "app.js"
    path.write_text(APP, encoding="utf-8")
    findings = scan_file_sast(path, "app.js")
    per_line = [(f.rule_id, f.line) for f in findings]
    assert len(per_line) == len(set(per_line))
    assert all(f.rule_id in JS_TAINT_RULE_IDS or "KHOPESH-SAST-1" in f.rule_id for f in findings)
    # the static eval("1 + 1") that the pattern rule used to flag is gone
    assert not [f for f in findings if f.line == 17]


def test_missing_extra_returns_no_findings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(js_taint, "tree_sitter_available", lambda: False)
    assert analyze_js_file(tmp_path / "x.js", "x.js", "eval(req.query.a);") == []
