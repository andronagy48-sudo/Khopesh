# ruff: noqa
# EXPECT: CWE-78
import os

from flask import Flask

app = Flask(__name__)


@app.route("/hosts/<host>/ping")
def ping(host):
    return os.system("ping -c 1 " + host)
