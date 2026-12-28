# ruff: noqa
# EXPECT: CWE-95
from flask import request


def run_snippet() -> None:
    exec(compile(request.args["code"], "<snippet>", "exec"))
