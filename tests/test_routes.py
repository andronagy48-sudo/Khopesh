"""Tests for framework route modelling: a handler's parameters are request data.

A view function is never called from inside the project, so without route modelling
its parameters are only `MEDIUM` ("an uncalled function"). These tests pin the three
frameworks Khopesh understands: the parameter named in the path is a `STRONG` source
and the path carries it to the sink.
"""

from __future__ import annotations

from pathlib import Path

from khopesh.engines.taint import analyze_sources
from khopesh.models import Finding


def scan(tmp_path: Path, files: dict[str, str]) -> dict[str, list[Finding]]:
    sources = []
    for name, source in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
        sources.append((name, path, source))
    index = analyze_sources(sources)
    return {name: index.findings_for(name) for name in files}


def test_flask_route_parameter_reaches_the_sink(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "app.py": (
                "import os\n"
                "from flask import Flask\n"
                "\n"
                "app = Flask(__name__)\n"
                "\n"
                "@app.route('/hosts/<host>/ping')\n"
                "def ping(host):\n"
                "    return os.system('ping -c 1 ' + host)\n"
                "\n"
                "@app.route('/hosts/<int:idx>/ping')\n"
                "def ping_safe(idx):\n"
                "    return os.system('ping -c 1 127.0.0.1')\n"
            )
        },
    )
    findings = out["app.py"]
    assert [f.rule_id for f in findings] == ["KHOPESH-SAST-002"]
    assert findings[0].line == 8
    assert findings[0].confidence == "HIGH"
    assert "flask route parameter `host`" in str(findings[0].dataflow[0]["label"])


def test_blueprint_and_get_decorators_are_recognised(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "views.py": (
                "import sqlite3\n"
                "from flask import Blueprint\n"
                "\n"
                "bp = Blueprint('x', __name__)\n"
                "\n"
                "@bp.get('/users/<uid>')\n"
                "def user(uid):\n"
                "    cur = sqlite3.connect('db').cursor()\n"
                "    cur.execute(f\"SELECT * FROM users WHERE id = {uid}\")\n"
                "    return cur.fetchall()\n"
            )
        },
    )
    assert [f.rule_id for f in out["views.py"]] == ["KHOPESH-SAST-006"]


def test_django_urlconf_links_the_path_to_the_view(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "urls.py": (
                "from django.urls import path, re_path\n"
                "from . import views\n"
                "\n"
                "urlpatterns = [\n"
                "    path('user/<int:uid>', views.user),\n"
                "    re_path(r'^item/(?P<name>\\w+)$', views.item),\n"
                "    path('health', views.health),\n"
                "]\n"
            ),
            "views.py": (
                "import sqlite3\n"
                "\n"
                "def user(request, uid):\n"
                "    return sqlite3.connect('db').execute(f'SELECT * FROM u WHERE id = {uid}')\n"
                "\n"
                "def item(request, name):\n"
                "    return sqlite3.connect('db').execute('SELECT 1').fetchall()\n"
                "\n"
                "def health(request):\n"
                "    return sqlite3.connect('db').execute('SELECT 1').fetchall()\n"
            ),
        },
    )
    assert out["urls.py"] == []
    assert [f.rule_id for f in out["views.py"]] == ["KHOPESH-SAST-006"]
    assert out["views.py"][0].line == 4
    assert "django route parameter `uid`" in str(out["views.py"][0].dataflow[0]["label"])


def test_fastapi_endpoint_parameters_are_request_data(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "main.py": (
                "import os\n"
                "from fastapi import FastAPI, Request\n"
                "\n"
                "app = FastAPI()\n"
                "\n"
                "@app.get('/items/{item_id}')\n"
                "async def read_item(item_id: str):\n"
                "    return os.system('ping ' + item_id)\n"
                "\n"
                "@app.get('/search')\n"
                "async def search(request: Request, q: str = ''):\n"
                "    return os.system('grep ' + q)\n"
                "\n"
                "@app.get('/health')\n"
                "async def health():\n"
                "    return os.system('true')\n"
            )
        },
    )
    lines = sorted(f.line for f in out["main.py"])
    assert lines == [8, 12]
    assert all(f.rule_id == "KHOPESH-SAST-002" for f in out["main.py"])
    assert all(f.confidence == "HIGH" for f in out["main.py"])


def test_a_route_without_a_tainted_parameter_stays_clean(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "app.py": (
                "import os\n"
                "from flask import Flask\n"
                "\n"
                "app = Flask(__name__)\n"
                "\n"
                "@app.route('/status')\n"
                "def status():\n"
                "    return os.system('uptime')\n"
            )
        },
    )
    assert out["app.py"] == []


def test_route_parameter_propagates_through_helpers(tmp_path: Path) -> None:
    out = scan(
        tmp_path,
        {
            "app.py": (
                "import subprocess\n"
                "from flask import Flask\n"
                "\n"
                "app = Flask(__name__)\n"
                "\n"
                "def build_cmd(target):\n"
                "    return f'ping -c 1 {target}'\n"
                "\n"
                "@app.post('/ping/<target>')\n"
                "def ping(target):\n"
                "    return subprocess.run(build_cmd(target), shell=True)\n"
            )
        },
    )
    findings = out["app.py"]
    assert [f.rule_id for f in findings] == ["KHOPESH-SAST-003"]
    kinds = [step["kind"] for step in findings[0].dataflow]
    assert kinds == ["source", "call", "return", "sink"]
