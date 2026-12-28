# ruff: noqa
# EXPECT: NONE
import os

from flask import Flask

app = Flask(__name__)


@app.route("/hosts/<int:idx>/ping")
def ping(idx):
    return os.system("ping -c 1 127.0.0.1")
