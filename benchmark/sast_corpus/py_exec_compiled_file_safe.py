# ruff: noqa
# EXPECT: NONE


def load_config(path: str) -> None:
    with open(path) as config_file:
        exec(compile(config_file.read(), path, "exec"), {})
