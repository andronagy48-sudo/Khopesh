"""Tests for the inter-procedural taint engine (`khopesh.engines.taint`).

Every case is a small project written to a temporary directory, so the tests also
cover what the engine does with real file layouts: callers in other files, methods
on classes, and modules that only call their own helpers.
"""

from __future__ import annotations

from pathlib import Path

from khopesh.engines.taint import analyze_sources, dataflow_summary
from khopesh.models import Finding


def scan(tmp_path: Path, files: dict[str, str], include_weak: bool = False) -> dict[str, list[Finding]]:
    sources = []
    for name, source in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
        sources.append((name, path, source))
    index = analyze_sources(sources, include_weak=include_weak)
    return {name: index.findings_for(name) for name in files}


def rules(findings: list[Finding]) -> list[str]:
    return [f.rule_id for f in findings]


def test_direct_source_to_sink_is_reported_with_the_path(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "app.py": (
                "from flask import request\n"
                "import os\n"
                "\n"
                "def ping():\n"
                "    host = request.args.get('host')\n"
                "    return os.system('ping -c 1 ' + host)\n"
            )
        },
    )
    findings = out["app.py"]
    assert rules(findings) == ["KHOPESH-SAST-002"]
    finding = findings[0]
    assert finding.severity.value == "HIGH"
    assert finding.confidence == "HIGH"
    assert finding.line == 6
    assert [step["kind"] for step in finding.dataflow] == ["source", "sink"]
    assert finding.dataflow[0]["line"] == 5
    assert "request.args" in str(finding.dataflow[0]["label"])
    assert "os.system" in dataflow_summary(finding)


def test_source_reaching_a_sink_through_one_function(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "app.py": (
                "import subprocess\n"
                "from flask import request\n"
                "\n"
                "def _archive_cmd(name):\n"
                "    return f'tar -czf {name}.tar.gz .'\n"
                "\n"
                "def archive():\n"
                "    subprocess.Popen(_archive_cmd(request.form['name']), shell=True)\n"
            )
        },
    )
    findings = out["app.py"]
    assert rules(findings) == ["KHOPESH-SAST-003"]
    kinds = [step["kind"] for step in findings[0].dataflow]
    assert kinds == ["source", "call", "return", "sink"]
    assert "_archive_cmd" in str(findings[0].dataflow[1]["label"])


def test_two_function_hops_across_files_keep_the_whole_path(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "views.py": (
                "from flask import request\n"
                "from service import run_query\n"
                "\n"
                "def search(conn):\n"
                "    term = request.args['q']\n"
                "    return run_query(conn, term)\n"
            ),
            "service.py": (
                "def build_sql(term):\n"
                "    return f\"SELECT * FROM items WHERE name = '{term}'\"\n"
                "\n"
                "def run_query(conn, term):\n"
                "    return conn.cursor().execute(build_sql(term))\n"
            ),
        },
    )
    assert out["views.py"] == []
    assert rules(out["service.py"]) == ["KHOPESH-SAST-006"]
    flow = out["service.py"][0].dataflow
    assert flow[0]["file"] == "views.py"
    assert flow[-1]["file"] == "service.py"
    assert any("build_sql" in str(step["label"]) for step in flow)


def test_sanitizers_clear_the_taint(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "safe.py": (
                "import shlex\n"
                "import sqlite3\n"
                "import subprocess\n"
                "from flask import request\n"
                "\n"
                "ALLOWED = {'created_at', 'email'}\n"
                "\n"
                "def run():\n"
                "    subprocess.run(f'echo {shlex.quote(request.args[\"m\"])}', shell=True)\n"
                "    count = int(request.args['n'])\n"
                "    subprocess.run(f'head -n {count} /var/log/app.log', shell=True)\n"
                "    col = request.args['col']\n"
                "    if col not in ALLOWED:\n"
                "        raise ValueError(col)\n"
                "    sqlite3.connect(':memory:').execute(f'SELECT * FROM t ORDER BY {col}')\n"
            )
        },
    )
    assert out["safe.py"] == []


def test_parameterized_query_and_constants_are_not_reported(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "safe.py": (
                "import os\n"
                "import sqlite3\n"
                "\n"
                "STATIC = 'SELECT id FROM users WHERE active = 1'\n"
                "\n"
                "def run(conn, uid):\n"
                "    conn.execute('SELECT * FROM users WHERE id = ?', (uid,))\n"
                "    conn.execute(STATIC)\n"
                "    os.system('uname -a')\n"
            )
        },
    )
    assert out["safe.py"] == []


def test_no_path_no_finding(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "clean.py": (
                "import hashlib\n"
                "import pickle\n"
                "import yaml\n"
                "\n"
                "def load(stream):\n"
                "    return yaml.load(stream, Loader=yaml.SafeLoader)\n"
                "\n"
                "def digest(data: bytes) -> str:\n"
                "    return hashlib.sha256(data).hexdigest()\n"
                "\n"
                "def decode(raw: str):\n"
                "    return pickle.loads(b'')  if False else raw\n"
            )
        },
    )
    assert out["clean.py"] == []


def test_compiled_code_object_is_not_a_string_injection_sink(tmp_path: Path) -> None:
    """Flask's `Config.from_pyfile` and Jinja's `exec(compile(...))` pattern."""
    out = scan(
        tmp_path,
        {
            "loader.py": (
                "import types\n"
                "\n"
                "def from_pyfile(path):\n"
                "    with open(path, 'rb') as config_file:\n"
                "        exec(compile(config_file.read(), path, 'exec'), {})\n"
            ),
            "web.py": (
                "from flask import request\n"
                "\n"
                "def run():\n"
                "    exec(request.args['code'])\n"
            ),
        },
    )
    assert out["loader.py"] == []
    assert rules(out["web.py"]) == ["KHOPESH-SAST-001"]


def test_pickle_of_a_local_cache_stream_is_not_reported(tmp_path: Path) -> None:
    """Jinja's `Bucket.load_bytecode(self, f: t.BinaryIO)` pattern."""
    out = scan(
        tmp_path,
        {
            "cache.py": (
                "import pickle\n"
                "import typing as t\n"
                "\n"
                "class Bucket:\n"
                "    def load_bytecode(self, f: t.BinaryIO) -> None:\n"
                "        self.checksum = pickle.load(f)\n"
                "\n"
                "class Cache:\n"
                "    def load_bytecode(self, bucket: Bucket) -> None:\n"
                "        with open('/tmp/cache.bin', 'rb') as f:\n"
                "            bucket.load_bytecode(f)\n"
            ),
            "web.py": (
                "import pickle\n"
                "from flask import request\n"
                "\n"
                "def decode():\n"
                "    return pickle.loads(request.data)\n"
            ),
        },
    )
    assert out["cache.py"] == []
    assert rules(out["web.py"]) == ["KHOPESH-SAST-004"]


def test_file_path_and_template_sinks_need_request_level_taint(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "app.py": (
                "from flask import render_template_string, request\n"
                "\n"
                "def read():\n"
                "    return open(request.args['path']).read()\n"
                "\n"
                "def render():\n"
                "    return render_template_string(request.args['tpl'])\n"
                "\n"
                "def library_api(path):\n"
                "    return open(path).read()\n"
            )
        },
    )
    lines = {f.line: f.rule_id for f in out["app.py"]}
    assert lines == {4: "KHOPESH-SAST-011", 7: "KHOPESH-SAST-012"}


def test_container_and_alias_propagation(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "app.py": (
                "import os\n"
                "from os import system as run_shell\n"
                "from flask import request\n"
                "\n"
                "def from_dict(conn):\n"
                "    queries = {'by_id': f\"SELECT * FROM t WHERE id = {request.args['id']}\"}\n"
                "    return conn.execute(queries['by_id'])\n"
                "\n"
                "def from_list():\n"
                "    cmds = [f'rm -rf {request.args[\"dir\"]}']\n"
                "    return os.system(cmds[0])\n"
                "\n"
                "def aliased_import():\n"
                "    return run_shell(f'cat {request.args[\"f\"]}')\n"
                "\n"
                "def aliased_builtin():\n"
                "    evaluator = eval\n"
                "    return evaluator(request.args['expr'])\n"
            )
        },
    )
    lines = sorted((f.line, f.rule_id) for f in out["app.py"])
    assert lines == [
        (7, "KHOPESH-SAST-006"),
        (11, "KHOPESH-SAST-002"),
        (14, "KHOPESH-SAST-002"),
        (18, "KHOPESH-SAST-001"),
    ]


def test_unknown_globals_are_untrusted(tmp_path: Path) -> None:
    out = scan(tmp_path, {"app.py": "eval(user_input)\n"})
    assert rules(out["app.py"]) == ["KHOPESH-SAST-001"]
    assert "global" in str(out["app.py"][0].dataflow[0]["label"])


def test_weak_sources_are_only_reported_on_request(tmp_path: Path) -> None:
    files = {
        "config.py": (
            "import os\n"
            "import pickle\n"
            "\n"
            "def load():\n"
            "    with open(os.environ['CACHE'], 'rb') as f:\n"
            "        return pickle.load(f)\n"
        )
    }
    assert scan(tmp_path, files)["config.py"] == []
    weak = scan(tmp_path, files, include_weak=True)["config.py"]
    assert sorted(rules(weak)) == ["KHOPESH-SAST-004", "KHOPESH-SAST-011"]


def test_the_same_sink_is_reported_once_when_reached_by_two_callers(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "app.py": (
                "import os\n"
                "from flask import request\n"
                "\n"
                "def run(cmd):\n"
                "    return os.system(cmd)\n"
                "\n"
                "def a():\n"
                "    return run(request.args['x'])\n"
                "\n"
                "def b():\n"
                "    return run(request.form['y'])\n"
            )
        },
    )
    assert rules(out["app.py"]) == ["KHOPESH-SAST-002"]
    assert out["app.py"][0].line == 5


def test_return_value_taint_survives_a_variable_assignment(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "app.py": (
                "import sqlite3\n"
                "from flask import request\n"
                "\n"
                "def _build(uid):\n"
                "    return 'SELECT * FROM users WHERE id = ' + uid\n"
                "\n"
                "def load(conn):\n"
                "    uid = request.args['uid']\n"
                "    query = _build(uid)\n"
                "    conn.cursor().execute(query)\n"
            )
        },
    )
    assert rules(out["app.py"]) == ["KHOPESH-SAST-006"]
    assert [step["kind"] for step in out["app.py"][0].dataflow] == ["source", "call", "return", "sink"]


def test_class_attribute_keeps_the_path_from_the_constructor(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "runner.py": (
                "import os\n"
                "\n"
                "class Runner:\n"
                "    def __init__(self, cmd):\n"
                "        self.cmd = cmd\n"
                "\n"
                "    def run(self):\n"
                "        return os.system(self.cmd)\n"
                "\n"
                "class Safe:\n"
                "    def __init__(self):\n"
                "        self.cmd = 'ls -la'\n"
                "\n"
                "    def run(self):\n"
                "        return os.system(self.cmd)\n"
            )
        },
    )
    findings = out["runner.py"]
    assert rules(findings) == ["KHOPESH-SAST-002"]
    assert findings[0].line == 8
    labels = [str(step["label"]) for step in findings[0].dataflow]
    assert any("__init__" in label for label in labels)
    assert any("self.cmd" in label for label in labels)


def test_dict_keys_are_tracked_separately(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "app.py": (
                "import os\n"
                "from flask import request\n"
                "\n"
                "def run():\n"
                "    commands = {'safe': 'ls -la', 'user': f'cat {request.args[\"f\"]}'}\n"
                "    os.system(commands['safe'])\n"
                "    os.system(commands['user'])\n"
            )
        },
    )
    findings = out["app.py"]
    assert rules(findings) == ["KHOPESH-SAST-002"]
    assert findings[0].line == 7


def test_compiled_request_source_is_reported_and_a_config_file_is_not(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "app.py": (
                "from flask import request\n"
                "\n"
                "def from_request():\n"
                "    exec(compile(request.args['code'], '<x>', 'exec'))\n"
                "\n"
                "def from_config(path):\n"
                "    with open(path) as f:\n"
                "        exec(compile(f.read(), path, 'exec'), {})\n"
            )
        },
    )
    findings = out["app.py"]
    assert rules(findings) == ["KHOPESH-SAST-001"]
    assert findings[0].line == 4
    assert findings[0].confidence == "HIGH"


def test_weak_paths_report_at_low_confidence(tmp_path: Path) -> None:
    files = {
        "config.py": (
            "import os\n"
            "import pickle\n"
            "\n"
            "def load():\n"
            "    with open(os.environ['CACHE'], 'rb') as f:\n"
            "        return pickle.load(f)\n"
        )
    }
    weak = scan(tmp_path, files, include_weak=True)["config.py"]
    deserialize = [f for f in weak if f.rule_id == "KHOPESH-SAST-004"]
    assert deserialize and deserialize[0].confidence == "LOW"
