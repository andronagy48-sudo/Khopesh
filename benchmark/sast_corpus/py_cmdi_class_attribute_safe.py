# ruff: noqa
# EXPECT: NONE
import os


class Lister:
    """The same shape, but the command is a literal."""

    def __init__(self) -> None:
        self.cmd = "ls -la"

    def run(self) -> int:
        return os.system(self.cmd)
