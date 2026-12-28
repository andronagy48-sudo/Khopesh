# ruff: noqa
# EXPECT: CWE-78
import os


class Runner:
    """A command stored on the instance and run later."""

    def __init__(self, cmd: str) -> None:
        self.cmd = cmd

    def run(self) -> int:
        return os.system(self.cmd)
