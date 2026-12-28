"""Demo web app with deliberate vulnerabilities. Do not deploy."""

import os
import sqlite3

import requests
import yaml

API_KEY = "q7Zp2Lw9Rt4Yx8Nc3Vb6Mk1Jh5Gd0Sf7Ae2Uy9Io4P"


def find_user(conn: sqlite3.Connection, username: str) -> list[tuple]:
    # SAST: SQL injection - the username is interpolated straight into the query
    query = f"SELECT id, email FROM users WHERE username = '{username}'"
    return conn.execute(query).fetchall()


def ping_host(host: str) -> int:
    # SAST: command injection - shell metacharacters in `host` reach the shell
    return os.system("ping -c 1 " + host)


def load_profile(raw: str) -> dict:
    # SAST: unsafe YAML load - full loader can build arbitrary Python objects
    return yaml.load(raw, Loader=yaml.Loader)


def call_internal(url: str) -> str:
    # SAST: TLS verification disabled
    return requests.get(url, verify=False).text


def evaluate(expression: str) -> int:
    # SAST: eval() on user input
    return eval(expression)
