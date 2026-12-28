"""Inter-procedural taint analysis for Python source (the core of Khopesh SAST).

The engine answers one question for every dangerous call it meets: does data the
program does not control reach this sink, and through which statements and
functions? A call with no such path is not reported. That is the difference
between this and a pattern matcher that flags every ``eval()`` it sees.

Taint levels
------------
``STRONG``  request data, network responses, stdin: an attacker chooses it.
``MEDIUM``  a parameter of a function whose callers are outside the scan, or
            ``sys.argv``: untrusted in the general case, unknown in this one.
``WEAK``    local file contents, environment variables and stream objects:
            configuration the operator controls. Only reported with
            ``include_weak=True``.
``CLEAN``   everything else.

Each sink declares the lowest level that makes it a finding, so a library that
accepts a file path as a parameter is not reported for opening it while
``open(request.args["path"])`` still is.

What is covered, and what is not, is documented in ``docs/taint.md``.
"""

from __future__ import annotations

import ast
import builtins
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from khopesh.models import EngineCategory, Finding, Severity

CLEAN = 0
WEAK = 1
MEDIUM = 2
STRONG = 3

LEVEL_NAMES = {CLEAN: "clean", WEAK: "weak", MEDIUM: "medium", STRONG: "strong"}

#: Longest data-flow path kept on a finding. Paths are for a human to follow;
#: a 40-hop path is noise, and the first hops already name the source.
MAX_PATH_STEPS = 12

#: Guard against pathological call graphs: after this many function analyses the
#: engine stops descending and treats deeper calls as returning clean data.
MAX_ANALYSES = 20000

#: Above this many Python modules the project index is not built and each file
#: is analysed on its own (callers in other files are then unknown, which only
#: costs precision on inter-procedural paths, never correctness).
MAX_INDEXED_MODULES = 400


@dataclass(frozen=True, slots=True)
class Step:
    """One hop of a data-flow path."""

    kind: str  # source | call | return | sanitizer | sink
    file: str
    line: int
    label: str

    def to_dict(self) -> dict[str, object]:
        return {"kind": self.kind, "file": self.file, "line": self.line, "label": self.label}


@dataclass(frozen=True, slots=True)
class Taint:
    """Taint carried by one value, plus the path that produced it."""

    level: int = CLEAN
    steps: tuple[Step, ...] = ()
    code_object: bool = False

    @property
    def tainted(self) -> bool:
        return self.level > CLEAN

    def merge(self, other: Taint | None) -> Taint:
        """Join two values (assignment, branch merge, container element).

        The higher level wins; on a tie the shorter path is kept, which is
        almost always the more direct one to explain.
        """
        if other is None or other.level < self.level:
            return self
        if other.level > self.level:
            return other
        if len(other.steps) < len(self.steps):
            return other
        return self

    def push(self, kind: str, file: str, line: int, label: str) -> Taint:
        if self.level == CLEAN:
            return self
        if len(self.steps) >= MAX_PATH_STEPS:
            return self
        return Taint(self.level, self.steps + (Step(kind, file, line, label),), self.code_object)

    def with_code_object(self) -> Taint:
        return Taint(self.level, self.steps, True)

    def at_least(self, level: int) -> bool:
        return self.level >= level


@dataclass(frozen=True, slots=True)
class SourceSpec:
    """A place attacker- or operator-controlled data enters the program."""

    name: str
    level: int
    label: str
    suffix: bool = False  # match by dotted segment, so `flask.request.args` matches


SOURCES: tuple[SourceSpec, ...] = (
    SourceSpec("request.args", STRONG, "request.args", suffix=True),
    SourceSpec("request.form", STRONG, "request.form", suffix=True),
    SourceSpec("request.values", STRONG, "request.values", suffix=True),
    SourceSpec("request.json", STRONG, "request.json", suffix=True),
    SourceSpec("request.data", STRONG, "request.data", suffix=True),
    SourceSpec("request.cookies", STRONG, "request.cookies", suffix=True),
    SourceSpec("request.headers", STRONG, "request.headers", suffix=True),
    SourceSpec("request.files", STRONG, "request.files", suffix=True),
    SourceSpec("request.query_string", STRONG, "request.query_string", suffix=True),
    SourceSpec("request.stream", STRONG, "request.stream", suffix=True),
    SourceSpec("request.get_json", STRONG, "request.get_json()", suffix=True),
    SourceSpec("request.get_data", STRONG, "request.get_data()", suffix=True),
    SourceSpec("request.GET", STRONG, "request.GET", suffix=True),
    SourceSpec("request.POST", STRONG, "request.POST", suffix=True),
    SourceSpec("request.body", STRONG, "request.body", suffix=True),
    SourceSpec("request.META", STRONG, "request.META", suffix=True),
    SourceSpec("request.FILES", STRONG, "request.FILES", suffix=True),
    SourceSpec("request.COOKIES", STRONG, "request.COOKIES", suffix=True),
    SourceSpec("request.query_params", STRONG, "request.query_params", suffix=True),
    SourceSpec("request.path_params", STRONG, "request.path_params", suffix=True),
    SourceSpec("input", STRONG, "input()"),
    SourceSpec("builtins.input", STRONG, "input()"),
    SourceSpec("raw_input", STRONG, "raw_input()"),
    SourceSpec("sys.stdin", STRONG, "sys.stdin", suffix=True),
    SourceSpec("sys.argv", MEDIUM, "sys.argv", suffix=True),
    SourceSpec("os.environ", WEAK, "os.environ", suffix=True),
    SourceSpec("os.getenv", WEAK, "os.getenv()"),
    SourceSpec("os.environb", WEAK, "os.environb", suffix=True),
)

#: Calls whose return value is attacker-controlled.
STRONG_CALL_PREFIXES: tuple[tuple[str, str], ...] = (
    ("requests.", "HTTP response body"),
    ("httpx.", "HTTP response body"),
    ("urllib.request.", "HTTP response body"),
    ("http.client.", "HTTP response body"),
    ("socket.recv", "socket.recv()"),
    ("socket.recvfrom", "socket.recv()"),
    ("aiohttp.", "HTTP response body"),
)

#: Calls whose return value is operator-controlled configuration or a local file.
WEAK_CALL_PREFIXES: tuple[tuple[str, str], ...] = (
    ("json.load", "json.load() from a file"),
    ("yaml.safe_load", "yaml.safe_load() from a file"),
    ("csv.reader", "csv.reader() from a file"),
)

#: Values that are safe to pass on: the result carries no attacker data.
SANITIZERS: tuple[str, ...] = (
    "int",
    "builtins.int",
    "float",
    "builtins.float",
    "bool",
    "builtins.bool",
    "len",
    "builtins.len",
    "shlex.quote",
    "shlex.escape",
    "html.escape",
    "markupsafe.escape",
    "bleach.clean",
    "werkzeug.utils.secure_filename",
    "secure_filename",
    "urllib.parse.quote",
    "urllib.parse.quote_plus",
    "urllib.parse.unquote",
    "os.path.basename",
    "pathlib.Path.name",
    "ast.literal_eval",
    "uuid.UUID",
    "uuid.uuid5",
    "json.dumps",
    "ipaddress.ip_address",
    "ipaddress.ip_network",
    "socket.inet_aton",
    "socket.inet_pton",
    "uuid.uuid4",
    "secrets.token_hex",
    "secrets.token_urlsafe",
)

#: Calls that hand their input back out, so taint flows through them unchanged.
PASS_THROUGH_SUFFIXES: tuple[str, ...] = (
    ".strip",
    ".lstrip",
    ".rstrip",
    ".lower",
    ".upper",
    ".title",
    ".capitalize",
    ".casefold",
    ".replace",
    ".format",
    ".format_map",
    ".join",
    ".split",
    ".rsplit",
    ".splitlines",
    ".encode",
    ".decode",
    ".removeprefix",
    ".removesuffix",
    ".zfill",
    ".ljust",
    ".rjust",
    ".center",
    ".expandtabs",
    ".partition",
    ".rpartition",
    ".translate",
)

PASS_THROUGH_NAMES: tuple[str, ...] = (
    "str",
    "builtins.str",
    "bytes",
    "builtins.bytes",
    "bytearray",
    "list",
    "builtins.list",
    "tuple",
    "builtins.tuple",
    "dict",
    "builtins.dict",
    "set",
    "builtins.set",
    "sorted",
    "builtins.sorted",
    "reversed",
    "builtins.reversed",
    "iter",
    "builtins.iter",
    "next",
    "builtins.next",
    "enumerate",
    "builtins.enumerate",
    "zip",
    "builtins.zip",
    "map",
    "builtins.map",
    "filter",
    "builtins.filter",
    "repr",
    "builtins.repr",
    "format",
    "builtins.format",
    "os.path.join",
    "os.path.abspath",
    "os.path.normpath",
    "os.path.normcase",
    "os.path.expanduser",
    "os.path.expandvars",
    "os.path.dirname",
    "os.path.split",
    "os.fspath",
    "os.path.realpath",
    "pathlib.Path",
    "pathlib.PurePath",
    "json.loads",
    "json.dumps",
    "urllib.parse.urlencode",
    "urllib.parse.urljoin",
    "urllib.parse.urlparse",
    "textwrap.dedent",
    "string.Template",
    "re.sub",
    "re.findall",
    "re.search",
    "re.match",
)


@dataclass(frozen=True, slots=True)
class SinkSpec:
    """A call that is dangerous when tainted data reaches a given argument."""

    rule_id: str
    kind: str  # exec | command | subprocess | deserialize | yaml | sql | path | ssti
    names: tuple[str, ...]
    prefixes: tuple[str, ...]
    title: str
    severity: Severity
    cwe: str
    owasp: str
    description: str
    remediation: str
    arg_index: int = 0
    kwarg: str | None = None
    min_level: int = MEDIUM


EXEC_SINK = SinkSpec(
    rule_id="KHOPESH-SAST-001",
    kind="exec",
    names=("eval", "exec", "builtins.eval", "builtins.exec"),
    prefixes=(),
    title="Dangerous dynamic code execution via {name}()",
    severity=Severity.CRITICAL,
    cwe="CWE-95",
    owasp="A03:2021-Injection",
    description=(
        "`{name}()` compiles and runs the string it is given. The data-flow path shows request or "
        "parameter data reaching that string, so the caller can run arbitrary Python."
    ),
    remediation=(
        "Replace `eval()` with `ast.literal_eval()` for data, or with an explicit dispatch table. "
        "Never pass request data to `exec()`."
    ),
    min_level=MEDIUM,
)

SYSTEM_SINK = SinkSpec(
    rule_id="KHOPESH-SAST-002",
    kind="command",
    names=("os.system", "os.popen", "os.spawnl", "os.spawnv", "commands.getoutput"),
    prefixes=(),
    title="OS command injection sink via {name}()",
    severity=Severity.HIGH,
    cwe="CWE-78",
    owasp="A03:2021-Injection",
    description=(
        "`{name}()` hands its argument to the system shell, and the data-flow path shows external "
        "data reaching the command string."
    ),
    remediation="Use `subprocess.run([cmd, arg1, ...], shell=False, check=True)` with an argument list.",
    min_level=MEDIUM,
)

SUBPROCESS_SINK = SinkSpec(
    rule_id="KHOPESH-SAST-003",
    kind="subprocess",
    names=(
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.Popen",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
        "Popen",
        "check_output",
    ),
    prefixes=(),
    title="Subprocess invoked with shell=True and a tainted command",
    severity=Severity.HIGH,
    cwe="CWE-78",
    owasp="A03:2021-Injection",
    description=(
        "The command is a string run through the shell (`shell=True`) and the data-flow path shows "
        "external data reaching it, so shell metacharacters in that data are executed."
    ),
    remediation="Pass the command as an argument list and leave `shell=False` (the default).",
    min_level=MEDIUM,
)

DESERIALIZE_SINK = SinkSpec(
    rule_id="KHOPESH-SAST-004",
    kind="deserialize",
    names=(
        "pickle.load",
        "pickle.loads",
        "cPickle.load",
        "cPickle.loads",
        "dill.load",
        "dill.loads",
        "marshal.load",
        "marshal.loads",
        "shelve.open",
    ),
    prefixes=(),
    title="Unsafe deserialisation using {name}()",
    severity=Severity.CRITICAL,
    cwe="CWE-502",
    owasp="A08:2021-Software and Data Integrity Failures",
    description=(
        "`{name}()` rebuilds arbitrary Python objects, which can execute code. The data-flow path "
        "shows external data reaching the payload."
    ),
    remediation="Use a data-only format such as JSON, or verify a signature before deserialising.",
    min_level=MEDIUM,
)

YAML_SINK = SinkSpec(
    rule_id="KHOPESH-SAST-005",
    kind="yaml",
    names=("yaml.load", "yaml.load_all"),
    prefixes=(),
    title="Unsafe YAML deserialisation without SafeLoader",
    severity=Severity.HIGH,
    cwe="CWE-502",
    owasp="A08:2021-Software and Data Integrity Failures",
    description=(
        "`yaml.load()` without `SafeLoader` instantiates arbitrary Python objects, and the data-flow "
        "path shows external data reaching the document."
    ),
    remediation="Use `yaml.safe_load(stream)` or pass `Loader=yaml.SafeLoader`.",
    min_level=MEDIUM,
)

SQL_SINK = SinkSpec(
    rule_id="KHOPESH-SAST-006",
    kind="sql",
    names=("execute", "executemany", "executescript", "raw"),
    prefixes=(),
    title="SQL injection via a tainted query string",
    severity=Severity.CRITICAL,
    cwe="CWE-89",
    owasp="A03:2021-Injection",
    description=(
        "The query string passed to `.{name}()` is built from external data (the data-flow path shows "
        "where), so the caller can change the SQL being run."
    ),
    remediation=(
        "Use parameterised queries: `cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))`. "
        "Column and table names cannot be parameterised, so map them through an allow-list."
    ),
    min_level=MEDIUM,
)

PATH_SINK = SinkSpec(
    rule_id="KHOPESH-SAST-011",
    kind="path",
    names=("open", "builtins.open", "io.open", "os.remove", "os.unlink", "os.rmdir", "shutil.rmtree"),
    prefixes=(),
    title="File path from untrusted input ({name})",
    severity=Severity.HIGH,
    cwe="CWE-22",
    owasp="A01:2021-Broken Access Control",
    description=(
        "The path passed to `{name}()` comes from request data, so `..` sequences or absolute paths "
        "reach files outside the intended directory."
    ),
    remediation=(
        "Resolve the path and check it stays inside a base directory (`os.path.realpath`), or map the "
        "input through an allow-list of known files."
    ),
    min_level=STRONG,
)

SSTI_SINK = SinkSpec(
    rule_id="KHOPESH-SAST-012",
    kind="ssti",
    names=("render_template_string", "flask.render_template_string", "Template", "jinja2.Template"),
    prefixes=("Environment.from_string", "jinja2.Environment.from_string"),
    title="Template built from untrusted input ({name})",
    severity=Severity.HIGH,
    cwe="CWE-1336",
    owasp="A03:2021-Injection",
    description=(
        "A template is rendered from a string that request data reaches, so the caller can inject "
        "template syntax and reach the template engine's internals."
    ),
    remediation="Render a fixed template and pass data as context variables; never render user text as a template.",
    min_level=STRONG,
)

SINKS: tuple[SinkSpec, ...] = (
    EXEC_SINK,
    SYSTEM_SINK,
    SUBPROCESS_SINK,
    DESERIALIZE_SINK,
    YAML_SINK,
    SQL_SINK,
    PATH_SINK,
    SSTI_SINK,
)

#: Parameter annotations that mean "this is a stream, its bytes are local data".
STREAM_ANNOTATIONS: tuple[str, ...] = (
    "binaryio",
    "textio",
    "bufferedreader",
    "bufferedwriter",
    "fileio",
    "textiowrapper",
    "iobase",
    "io[",
    "stream",
    "file",
)

#: Parameter annotations that mean "this is a code object, not source text".
CODE_OBJECT_ANNOTATIONS: tuple[str, ...] = ("codetype", "codeobject")


def dotted_name(node: ast.AST) -> str:
    """`a.b.c` for a Name/Attribute chain, "" for anything else."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def segments_match(resolved: str, name: str) -> bool:
    """True when `name` appears in `resolved` as a whole dotted run of segments."""
    if not resolved or not name:
        return False
    if resolved == name:
        return True
    return resolved.startswith(name + ".") or resolved.endswith("." + name) or f".{name}." in f".{resolved}."


@dataclass(slots=True)
class FunctionInfo:
    """One function or method, with the module it lives in."""

    name: str
    qualname: str
    key: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    module: ModuleInfo
    params: tuple[str, ...]
    class_name: str = ""
    param_annotations: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class ModuleInfo:
    """One parsed Python module."""

    rel: str
    path: Path
    lines: list[str]
    tree: ast.Module
    imports: dict[str, str]
    functions: dict[str, FunctionInfo]
    methods: dict[str, list[FunctionInfo]]
    classes: dict[str, ast.ClassDef]
    module_taints: dict[str, Taint] = field(default_factory=dict)
    module_defined: set[str] = field(default_factory=set)


def _collect_imports(tree: ast.Module) -> dict[str, str]:
    """Map every local name an import binds to the dotted name it refers to."""
    imports: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                imports[local] = alias.name
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:  # relative import: keep the bare name, it still resolves locally
                base = ""
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                imports[local] = f"{base}.{alias.name}" if base else alias.name
    return imports


def _annotation_text(node: ast.AST | None) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node).lower()
    except (ValueError, AttributeError):  # pragma: no cover - unparse is stable on 3.10+
        return ""


def _build_function(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    module: ModuleInfo,
    class_name: str,
) -> FunctionInfo:
    args = node.args
    params = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]
    if args.vararg is not None:
        params.append(args.vararg.arg)
    if args.kwarg is not None:
        params.append(args.kwarg.arg)
    params = [p for p in params if p not in ("self", "cls")]
    annotations: dict[str, str] = {}
    for a in args.posonlyargs + args.args + args.kwonlyargs + [x for x in (args.vararg, args.kwarg) if x is not None]:
        text = _annotation_text(a.annotation)
        if text:
            annotations[a.arg] = text
    qualname = f"{class_name}.{node.name}" if class_name else node.name
    return FunctionInfo(
        name=node.name,
        qualname=qualname,
        key=f"{module.rel}::{qualname}",
        node=node,
        module=module,
        params=tuple(params),
        class_name=class_name,
        param_annotations=annotations,
    )


def parse_module(path: Path, rel: str, source: str) -> ModuleInfo | None:
    """Parse one file; ``None`` when it is not valid Python."""
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError:
        return None
    module = ModuleInfo(
        rel=rel,
        path=path,
        lines=source.splitlines(),
        tree=tree,
        imports=_collect_imports(tree),
        functions={},
        methods={},
        classes={},
    )
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            info = _build_function(node, module, "")
            module.functions[info.name] = info
        elif isinstance(node, ast.ClassDef):
            module.classes[node.name] = node
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    info = _build_function(sub, module, node.name)
                    module.methods.setdefault(info.name, []).append(info)
    return module


def resolve_dotted(module: ModuleInfo, raw: str) -> str:
    """Expand a locally imported name to the dotted name it refers to."""
    if not raw:
        return raw
    head, _, tail = raw.partition(".")
    target = module.imports.get(head)
    if target is None:
        return raw
    return f"{target}.{tail}" if tail else target


def _unique(items: list[FunctionInfo] | None) -> FunctionInfo | None:
    if not items or len(items) != 1:
        return None
    return items[0]


class ProjectIndex:
    """Every Python module in the scan, plus the call graph between them."""

    def __init__(self, modules: dict[str, ModuleInfo], include_weak: bool = True) -> None:
        self.modules = modules
        self.include_weak = include_weak
        self.functions_by_name: dict[str, list[FunctionInfo]] = {}
        self.methods_by_name: dict[str, list[FunctionInfo]] = {}
        self.callers: dict[str, set[str]] = {}
        #: Function key -> the parameters a framework fills from the request.
        self.route_params: dict[str, set[str]] = {}
        #: Function key -> the framework that registered it ("flask", "fastapi", "django").
        self.route_kind: dict[str, str] = {}
        self.findings: dict[str, list[Finding]] = {rel: [] for rel in modules}
        self.modules_by_dotted: dict[str, ModuleInfo] = {
            rel[:-3].replace("/", "."): module for rel, module in modules.items() if rel.endswith(".py")
        }
        self.analysed = False
        for module in modules.values():
            for info in module.functions.values():
                self.functions_by_name.setdefault(info.name, []).append(info)
            for infos in module.methods.values():
                for info in infos:
                    self.methods_by_name.setdefault(info.name, []).append(info)

    @classmethod
    def from_sources(
        cls,
        sources: Iterable[tuple[str, Path, str]],
        include_weak: bool = True,
    ) -> ProjectIndex:
        modules: dict[str, ModuleInfo] = {}
        for rel, path, source in sources:
            module = parse_module(path, rel, source)
            if module is not None:
                modules[rel] = module
        return cls(modules, include_weak=include_weak)

    # -- lookup -----------------------------------------------------------

    def lookup(self, module: ModuleInfo, resolved: str, current_class: str = "", param_types: dict[str, str] | None = None) -> FunctionInfo | None:
        """Find the local function a resolved call name refers to, if any."""
        name = resolved.rsplit(".", 1)[-1]
        head = resolved.split(".", 1)[0] if "." in resolved else ""
        if not head:
            info = module.functions.get(name)
            return info if info is not None else _unique(self.functions_by_name.get(name))
        if head in ("self", "cls") and current_class:
            for info in module.methods.get(name, []):
                if info.class_name == current_class:
                    return info
        typed = (param_types or {}).get(head, "")
        if typed:
            for info in module.methods.get(name, []):
                if info.class_name == typed:
                    return info
        if head in module.classes:
            for info in module.methods.get(name, []):
                if info.class_name == head:
                    return info
        # `service.run_query` where `service` is another scanned module.
        owner = self.modules_by_dotted.get(resolved.rsplit(".", 1)[0])
        if owner is None:
            owner = self._owner_by_suffix(resolved.rsplit(".", 1)[0])
        if owner is not None:
            info = owner.functions.get(name)
            if info is not None:
                return info
        candidate = _unique(module.methods.get(name, [])) or _unique(self.methods_by_name.get(name))
        if candidate is not None:
            return candidate
        return _unique(self.functions_by_name.get(name))

    def _owner_by_suffix(self, dotted: str) -> ModuleInfo | None:
        """`views` when the scanned module is `app.views` (a relative import)."""
        matches = [module for key, module in self.modules_by_dotted.items() if key.endswith("." + dotted)]
        return matches[0] if len(matches) == 1 else None

    def has_callers(self, info: FunctionInfo) -> bool:
        return bool(self.callers.get(info.key))

    # -- call graph -------------------------------------------------------

    def collect_callers(self) -> None:
        """Record which functions call which, so entry points can be found."""
        for module in self.modules.values():
            for info in list(module.functions.values()) + [m for ms in module.methods.values() for m in ms]:
                for node in ast.walk(info.node):
                    if not isinstance(node, ast.Call):
                        continue
                    resolved = resolve_dotted(module, dotted_name(node.func))
                    if not resolved:
                        continue
                    target = self.lookup(module, resolved, info.class_name)
                    if target is not None and target.key != info.key:
                        self.callers.setdefault(target.key, set()).add(info.key)
                    elif target is not None:
                        self.callers.setdefault(target.key, set()).add(info.key)

    def all_functions(self) -> list[FunctionInfo]:
        out: list[FunctionInfo] = []
        for module in self.modules.values():
            out.extend(module.functions.values())
            for infos in module.methods.values():
                out.extend(infos)
        return out

    # -- analysis ---------------------------------------------------------

    def collect_routes(self) -> None:
        """Find the handler functions a web framework calls with request data.

        Two shapes are recognised: a decorator whose first argument is a path
        (`@app.route("/user/<int:uid>")`, `@router.get("/items/{id}")`), and a Django
        urlconf entry (`path("user/<int:uid>", views.user)`). Parameters named in the
        path are request data; a FastAPI endpoint's other annotated parameters are too.
        """
        for module in self.modules.values():
            for info in list(module.functions.values()) + [m for ms in module.methods.values() for m in ms]:
                self._route_from_decorators(module, info)
            self._routes_from_urlconf(module)

    def _route_from_decorators(self, module: ModuleInfo, info: FunctionInfo) -> None:
        for decorator in info.node.decorator_list:
            if not isinstance(decorator, ast.Call):
                continue
            name = resolve_dotted(module, dotted_name(decorator.func))
            if name.rsplit(".", 1)[-1] not in ROUTE_DECORATORS:
                continue
            path = _path_literal(decorator)
            if path is None or not path.startswith("/"):
                continue
            named = _path_params(path)
            kind = "fastapi" if _is_fastapi_endpoint(info, path) else "flask"
            self.route_kind[info.key] = kind
            selected = self.route_params.setdefault(info.key, set())
            selected.update(param for param in info.params if param in named)
            if kind == "fastapi":
                for param in info.params:
                    if _is_request_object(info, param):
                        continue
                    if _is_dependency(info, param):
                        continue
                    selected.add(param)

    def _routes_from_urlconf(self, module: ModuleInfo) -> None:
        for node in ast.walk(module.tree):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            name = resolve_dotted(module, dotted_name(node.func))
            if name.rsplit(".", 1)[-1] not in URL_PATTERN_FUNCTIONS:
                continue
            pattern = node.args[0]
            if not (isinstance(pattern, ast.Constant) and isinstance(pattern.value, str)):
                continue
            if len(node.args) < 2:
                continue
            view_node = node.args[1]
            view_name = dotted_name(view_node)
            if not view_name or view_name.endswith(".as_view"):
                continue
            target = self.lookup(module, resolve_dotted(module, view_name))
            if target is None:
                continue
            named = _path_params(pattern.value)
            if not named:
                continue
            self.route_kind.setdefault(target.key, "django")
            selected = self.route_params.setdefault(target.key, set())
            selected.update(param for param in target.params if param in named)

    def analyse(self) -> None:
        if self.analysed:
            return
        self.analysed = True
        self.collect_callers()
        self.collect_routes()
        analyzer = TaintAnalyzer(self)
        analyzer.run()

    def covers(self, rel: str) -> bool:
        return rel in self.modules

    def findings_for(self, rel: str) -> list[Finding]:
        self.analyse()
        return list(self.findings.get(rel, []))


class _Frame:
    """Per-function analysis state: the environment and what was seen in it."""

    __slots__ = (
        "module", "info", "env", "returns", "aliases", "param_types", "file", "name",
        "attr_taints", "item_taints",
    )

    def __init__(
        self,
        module: ModuleInfo,
        info: FunctionInfo | None,
        env: dict[str, Taint],
        param_types: dict[str, str],
        name: str,
        attr_taints: dict[str, dict[str, Taint]] | None = None,
    ) -> None:
        self.module = module
        self.info = info
        self.env = env
        self.param_types = param_types
        self.name = name
        self.file = module.rel
        self.returns: list[Taint] = []
        self.aliases: dict[str, str] = {}
        #: Field-sensitive state: base name -> attribute -> taint (`self.command`, `cfg.path`).
        self.attr_taints: dict[str, dict[str, Taint]] = attr_taints if attr_taints is not None else {}
        #: Dict/list keys with a literal key -> taint; `"*"` holds the taint of unknown keys.
        self.item_taints: dict[str, dict[str, Taint]] = {}


def _annotation_tokens(text: str) -> set[str]:
    tokens: set[str] = set()
    current = ""
    for ch in text:
        if ch.isalnum() or ch == "_":
            current += ch
        else:
            if current:
                tokens.add(current)
            current = ""
    if current:
        tokens.add(current)
    return tokens


STREAM_ANNOTATION_TOKENS = frozenset(
    {
        "binaryio",
        "textio",
        "fileio",
        "textiowrapper",
        "bufferedreader",
        "bufferedwriter",
        "iobase",
        "bytesio",
        "stringio",
        "readable",
        "stream",
    }
)
CODE_OBJECT_ANNOTATION_TOKENS = frozenset({"codetype", "codeobject"})

#: Parameters that carry the request object itself, not request data.
REQUEST_OBJECT_TOKENS = frozenset({"request", "response", "httpsrequest", "httprequest", "websocket", "backgroundtasks"})


class TaintAnalyzer:
    """Walks the call graph, propagating taint and reporting the sinks it reaches."""

    def __init__(self, index: ProjectIndex) -> None:
        self.index = index
        self.include_weak = index.include_weak
        self._memo: dict[tuple[str, tuple[int, ...]], Taint] = {}
        self._active: set[str] = set()
        self._analysed: set[str] = set()
        self._analyses = 0
        self._findings: dict[tuple[str, str, int], Finding] = {}
        #: Attribute taint per class, shared by every method of that class.
        self._class_attrs: dict[str, dict[str, Taint]] = {}

    # -- driver -----------------------------------------------------------

    def run(self) -> None:
        for module in self.index.modules.values():
            self._analyze_module_level(module)
        # Constructors first: they are where a class's fields get their values, and
        # every other method reads those fields.
        for module in self.index.modules.values():
            for info in module.methods.get("__init__", []):
                self._analyze_function(info, {param: self._default_param_taint(info, param) for param in info.params})
        functions = self.index.all_functions()
        for info in functions:
            if not self.index.has_callers(info):
                self._analyze_entry(info)
        for info in functions:
            if info.key not in self._analysed:
                self._analyze_entry(info)
        for finding in self._findings.values():
            self.index.findings.setdefault(finding.file_path, []).append(finding)

    def _analyze_module_level(self, module: ModuleInfo) -> None:
        frame = _Frame(module, None, {}, {}, "<module>")
        for stmt in module.tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            self._exec_stmt(stmt, frame)
        module.module_taints = {name: taint for name, taint in frame.env.items() if taint.tainted}
        module.module_defined = set(frame.env)

    # -- functions --------------------------------------------------------

    def _analyze_entry(self, info: FunctionInfo) -> None:
        param_taints = {param: self._default_param_taint(info, param) for param in info.params}
        self._analyze_function(info, param_taints)

    def _default_param_taint(self, info: FunctionInfo, param: str) -> Taint:
        annotation = _annotation_tokens(info.param_annotations.get(param, ""))
        if param in self.index.route_params.get(info.key, set()):
            return Taint(
                STRONG,
                (
                    Step(
                        "source",
                        info.module.rel,
                        info.node.lineno,
                        f"{self.index.route_kind.get(info.key, 'route')} route parameter `{param}` of `{info.qualname}()`",
                    ),
                ),
            )
        step = Step(
            "source",
            info.module.rel,
            info.node.lineno,
            f"parameter `{param}` of `{info.qualname}()`",
        )
        if annotation & STREAM_ANNOTATION_TOKENS:
            return Taint(WEAK, (step,))
        return Taint(MEDIUM, (step,))

    def _analyze_function(self, info: FunctionInfo, param_taints: dict[str, Taint]) -> Taint:
        signature = tuple(param_taints.get(param, Taint()).level for param in info.params)
        key = (info.key, signature)
        cached = self._memo.get(key)
        if cached is not None:
            return cached
        if info.key in self._active or self._analyses >= MAX_ANALYSES:
            merged = Taint()
            for taint in param_taints.values():
                merged = merged.merge(taint)
            return merged
        self._analyses += 1
        self._active.add(info.key)
        self._analysed.add(info.key)
        applied = self._apply_annotations(info, dict(param_taints))
        param_types = {
            param: _annotation_tokens(annotation).pop()
            for param, annotation in info.param_annotations.items()
            if _annotation_tokens(annotation) and _looks_like_class(annotation)
        }
        attr_taints = (
            {"self": self._class_attrs.setdefault(f"{info.module.rel}::{info.class_name}", {})}
            if info.class_name
            else None
        )
        frame = _Frame(info.module, info, applied, param_types, info.qualname, attr_taints)
        self._exec_block(info.node.body, frame)
        self._active.discard(info.key)
        result = Taint()
        for taint in frame.returns:
            result = result.merge(taint)
        self._memo[key] = result
        return result

    def _apply_annotations(self, info: FunctionInfo, param_taints: dict[str, Taint]) -> dict[str, Taint]:
        for param, annotation in info.param_annotations.items():
            if param not in param_taints:
                continue
            tokens = _annotation_tokens(annotation)
            if tokens & CODE_OBJECT_ANNOTATION_TOKENS:
                param_taints[param] = param_taints[param].with_code_object()
            elif tokens & STREAM_ANNOTATION_TOKENS and param_taints[param].level == MEDIUM:
                param_taints[param] = Taint(WEAK, param_taints[param].steps)
        return param_taints

    # -- statements -------------------------------------------------------

    def _exec_block(self, stmts: Iterable[ast.stmt], frame: _Frame) -> None:
        for stmt in stmts:
            self._exec_stmt(stmt, frame)

    def _exec_stmt(self, stmt: ast.stmt, frame: _Frame) -> None:  # noqa: C901 - a statement dispatch table
        if isinstance(stmt, ast.Assign):
            taint = self._eval(stmt.value, frame)
            for target in stmt.targets:
                self._bind(target, taint, frame)
            if isinstance(stmt.value, ast.Dict):
                self._bind_dict_literal(stmt.targets, stmt.value, frame)
            self._track_alias(stmt.targets, stmt.value, frame)
        elif isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                taint = self._eval(stmt.value, frame)
                self._bind(stmt.target, taint, frame)
                self._track_alias([stmt.target], stmt.value, frame)
        elif isinstance(stmt, ast.AugAssign):
            taint = self._eval(stmt.value, frame).merge(self._eval(stmt.target, frame))
            self._bind(stmt.target, taint, frame)
        elif isinstance(stmt, ast.Expr):
            self._eval(stmt.value, frame)
        elif isinstance(stmt, ast.Return):
            frame.returns.append(self._eval(stmt.value, frame) if stmt.value is not None else Taint())
        elif isinstance(stmt, ast.If):
            self._eval(stmt.test, frame)
            guard = self._guard_name(stmt.test)
            saved = frame.env
            frame.env = dict(saved)
            if guard is not None and self._guard_is_positive(stmt.test):
                frame.env[guard] = Taint()
            self._exec_block(stmt.body, frame)
            body_env = frame.env
            frame.env = dict(saved)
            self._exec_block(stmt.orelse, frame)
            alt_env = frame.env
            merged = self._merge_envs([body_env, alt_env])
            if guard is not None and not self._guard_is_positive(stmt.test) and self._block_exits(stmt.body):
                merged[guard] = Taint()
            frame.env = merged
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            iter_taint = self._eval(stmt.iter, frame)
            saved = frame.env
            frame.env = dict(saved)
            self._bind(stmt.target, iter_taint, frame)
            self._exec_block(stmt.body, frame)
            loop_env = frame.env
            frame.env = loop_env
            self._exec_block(stmt.orelse, frame)
            frame.env = self._merge_envs([saved, loop_env, frame.env])
        elif isinstance(stmt, ast.While):
            self._eval(stmt.test, frame)
            saved = frame.env
            frame.env = dict(saved)
            self._exec_block(stmt.body, frame)
            loop_env = frame.env
            self._exec_block(stmt.orelse, frame)
            frame.env = self._merge_envs([saved, loop_env, frame.env])
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                taint = self._eval(item.context_expr, frame)
                if item.optional_vars is not None:
                    self._bind(item.optional_vars, taint, frame)
            self._exec_block(stmt.body, frame)
        elif isinstance(stmt, ast.Try):
            saved = frame.env
            frame.env = dict(saved)
            self._exec_block(stmt.body, frame)
            outs = [frame.env]
            for handler in stmt.handlers:
                frame.env = dict(outs[0])
                if handler.name:
                    frame.env[handler.name] = Taint()
                self._exec_block(handler.body, frame)
                outs.append(frame.env)
            frame.env = self._merge_envs(outs)
            self._exec_block(stmt.orelse, frame)
            self._exec_block(stmt.finalbody, frame)
        elif isinstance(stmt, ast.Raise):
            if stmt.exc is not None:
                self._eval(stmt.exc, frame)
        elif isinstance(stmt, ast.Assert):
            self._eval(stmt.test, frame)
            if stmt.msg is not None:
                self._eval(stmt.msg, frame)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        elif isinstance(stmt, ast.Match):
            self._eval(stmt.subject, frame)
            saved = frame.env
            outs = []
            for case in stmt.cases:
                frame.env = dict(saved)
                if case.guard is not None:
                    self._eval(case.guard, frame)
                self._exec_block(case.body, frame)
                outs.append(frame.env)
            frame.env = self._merge_envs([saved, *outs])

    def _merge_envs(self, envs: Iterable[dict[str, Taint]]) -> dict[str, Taint]:
        merged: dict[str, Taint] = {}
        for env in envs:
            for name, taint in env.items():
                merged[name] = merged[name].merge(taint) if name in merged else taint
        return merged

    def _bind(self, target: ast.AST, taint: Taint, frame: _Frame) -> None:
        if isinstance(target, ast.Name):
            frame.env[target.id] = taint
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._bind(elt, taint, frame)
        elif isinstance(target, ast.Starred):
            self._bind(target.value, taint, frame)
        elif isinstance(target, ast.Attribute):
            base = dotted_name(target.value)
            if base:
                frame.attr_taints.setdefault(base, {})[target.attr] = taint
        elif isinstance(target, ast.Subscript):
            base = dotted_name(target.value)
            key = _const_key(target.slice)
            if base and key is not None:
                fields = frame.item_taints.setdefault(base, {})
                fields[key] = taint
                fields["*"] = fields.get("*", Taint()).merge(taint)
            elif isinstance(target.value, ast.Name):
                name = target.value.id
                frame.env[name] = frame.env[name].merge(taint) if name in frame.env else taint

    def _bind_dict_literal(self, targets: Sequence[ast.AST], node: ast.Dict, frame: _Frame) -> None:
        """`d = {"cmd": tainted, "safe": clean}` keeps the two keys apart."""
        for target in targets:
            if not isinstance(target, ast.Name):
                continue
            fields = frame.item_taints.setdefault(target.id, {})
            for key_node, value_node in zip(node.keys, node.values, strict=False):
                if key_node is None:
                    continue
                key = _const_key(key_node)
                if key is None:
                    continue
                fields[key] = self._eval(value_node, frame)

    def _track_alias(self, targets: Sequence[ast.AST], value: ast.AST, frame: _Frame) -> None:
        if not isinstance(value, (ast.Name, ast.Attribute)):
            return
        resolved = resolve_dotted(frame.module, dotted_name(value))
        if resolved and _match_sink(resolved, None) is not None:
            for target in targets:
                if isinstance(target, ast.Name):
                    frame.aliases[target.id] = resolved

    # -- allow-list guards ------------------------------------------------

    def _guard_name(self, test: ast.AST) -> str | None:
        if not isinstance(test, ast.Compare) or len(test.ops) != 1:
            return None
        if not isinstance(test.ops[0], (ast.In, ast.NotIn)):
            return None
        if not isinstance(test.left, ast.Name):
            return None
        comparator = test.comparators[0]
        if not isinstance(comparator, (ast.Name, ast.Attribute, ast.Tuple, ast.List, ast.Set, ast.Dict, ast.Call)):
            return None
        return test.left.id

    def _guard_is_positive(self, test: ast.AST) -> bool:
        return isinstance(test, ast.Compare) and bool(test.ops) and isinstance(test.ops[0], ast.In)

    def _block_exits(self, body: list[ast.stmt]) -> bool:
        for stmt in body:
            if isinstance(stmt, (ast.Raise, ast.Return, ast.Continue, ast.Break)):
                return True
            if isinstance(stmt, ast.If) and self._block_exits(stmt.body) and self._block_exits(stmt.orelse):
                return True
        return False

    # -- expressions ------------------------------------------------------

    def _eval(self, node: ast.AST | None, frame: _Frame) -> Taint:  # noqa: C901 - an expression dispatch table
        if node is None:
            return Taint()
        if isinstance(node, ast.Constant):
            return Taint()
        if isinstance(node, ast.Name):
            taint = frame.env.get(node.id)
            if taint is not None:
                return taint
            module_taint = frame.module.module_taints.get(node.id)
            if module_taint is not None:
                return module_taint
            if node.id in ("self", "cls") or node.id.startswith("__"):
                return Taint()
            if node.id in frame.module.module_defined or node.id in frame.module.imports:
                return Taint()
            if hasattr(builtins, node.id):
                return Taint()
            # A global that is neither assigned in this module nor imported: it is
            # set somewhere the scan cannot see, so it is untrusted by default.
            return Taint(
                MEDIUM,
                (Step("source", frame.file, node.lineno, f"global `{node.id}` (set outside the scanned code)"),),
            )
        if isinstance(node, ast.Attribute):
            resolved = resolve_dotted(frame.module, dotted_name(node))
            source = _match_source(resolved)
            if source is not None:
                return Taint(source.level, (Step("source", frame.file, node.lineno, source.label),))
            base = dotted_name(node.value)
            if base:
                fields = frame.attr_taints.get(base)
                if fields is not None and node.attr in fields:
                    return fields[node.attr].push("field", frame.file, node.lineno, f"attribute `{base}.{node.attr}`")
            return self._eval(node.value, frame)
        if isinstance(node, ast.Subscript):
            resolved = resolve_dotted(frame.module, dotted_name(node.value))
            source = _match_source(resolved)
            if source is not None:
                return Taint(source.level, (Step("source", frame.file, node.lineno, f"{source.label}[...]"),))
            base = dotted_name(node.value)
            if base:
                fields = frame.item_taints.get(base)
                if fields is not None:
                    key = _const_key(node.slice)
                    if key is not None and key in fields:
                        return fields[key]
                    unknown = fields.get("*")
                    if unknown is not None:
                        return unknown
            return self._eval(node.value, frame).merge(self._eval(node.slice, frame))
        if isinstance(node, ast.Call):
            return self._eval_call(node, frame)
        if isinstance(node, ast.JoinedStr):
            taint = Taint()
            for value in node.values:
                if isinstance(value, ast.FormattedValue):
                    taint = taint.merge(self._eval(value.value, frame))
                    if value.format_spec is not None:
                        taint = taint.merge(self._eval(value.format_spec, frame))
            return taint
        if isinstance(node, ast.BinOp):
            return self._eval(node.left, frame).merge(self._eval(node.right, frame))
        if isinstance(node, ast.BoolOp):
            taint = Taint()
            for value in node.values:
                taint = taint.merge(self._eval(value, frame))
            return taint
        if isinstance(node, ast.UnaryOp):
            return self._eval(node.operand, frame)
        if isinstance(node, ast.IfExp):
            return self._eval(node.body, frame).merge(self._eval(node.orelse, frame))
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            taint = Taint()
            for elt in node.elts:
                taint = taint.merge(self._eval(elt, frame))
            return taint
        if isinstance(node, ast.Dict):
            taint = Taint()
            for key_node in node.keys:
                if key_node is not None:
                    taint = taint.merge(self._eval(key_node, frame))
            for value in node.values:
                taint = taint.merge(self._eval(value, frame))
            return taint
        if isinstance(node, ast.Starred):
            return self._eval(node.value, frame)
        if isinstance(node, ast.NamedExpr):
            taint = self._eval(node.value, frame)
            self._bind(node.target, taint, frame)
            return taint
        if isinstance(node, ast.Await):
            return self._eval(node.value, frame)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            taint = Taint()
            for generator in node.generators:
                taint = taint.merge(self._eval(generator.iter, frame))
                self._bind(generator.target, taint, frame)
                for condition in generator.ifs:
                    self._eval(condition, frame)
            if isinstance(node, ast.DictComp):
                taint = taint.merge(self._eval(node.key, frame)).merge(self._eval(node.value, frame))
            else:
                taint = taint.merge(self._eval(node.elt, frame))
            return taint
        if isinstance(node, ast.Slice):
            taint = Taint()
            for part in (node.lower, node.upper, node.step):
                if part is not None:
                    taint = taint.merge(self._eval(part, frame))
            return taint
        if isinstance(node, ast.Compare):
            self._eval(node.left, frame)
            for comparator in node.comparators:
                self._eval(comparator, frame)
            return Taint()
        return Taint()

    def _eval_call(self, node: ast.Call, frame: _Frame) -> Taint:
        name = self._call_name(node, frame)
        arg_taints = [self._eval(arg, frame) for arg in node.args]
        kw_taints = {kw.arg: self._eval(kw.value, frame) for kw in node.keywords if kw.arg is not None}
        star_kw = [(kw.value, self._eval(kw.value, frame)) for kw in node.keywords if kw.arg is None]
        # `f(**{"cmd": tainted})` names the parameter inside the dict.
        for value_node, _star_taint in star_kw:
            if isinstance(value_node, ast.Dict):
                for key_node, item_node in zip(value_node.keys, value_node.values, strict=False):
                    key = _const_key(key_node) if key_node is not None else None
                    if key is not None and key not in kw_taints:
                        kw_taints[key] = self._eval(item_node, frame)
        if isinstance(node.func, ast.Attribute) and not isinstance(node.func.value, (ast.Name, ast.Attribute)):
            # `open(path).read()`: the receiver is itself a call that may hold a sink.
            self._eval(node.func.value, frame)
        if not name:
            if isinstance(node.func, ast.Attribute):
                self._eval(node.func.value, frame)
            return Taint()

        spec = _match_sink(name, node)
        if spec is not None:
            self._check_sink(node, spec, name, frame, arg_taints, kw_taints)
            if spec.kind == "path" and name.rsplit(".", 1)[-1] == "open":
                return _stream_taint(frame.file, node.lineno, "contents of a file opened here")
            return Taint()

        source = _match_source(name)
        if source is not None:
            return Taint(source.level, (Step("source", frame.file, node.lineno, f"{name}()"),))

        if name in ("getattr", "builtins.getattr") and len(node.args) >= 2:
            # `getattr(obj, "cmd")` with a literal name is `obj.cmd`.
            base = dotted_name(node.args[0])
            attr_node = node.args[1]
            if base and isinstance(attr_node, ast.Constant) and isinstance(attr_node.value, str):
                fields = frame.attr_taints.get(base)
                attr = str(attr_node.value)
                if fields is not None and attr in fields:
                    return fields[attr].push("field", frame.file, node.lineno, f"getattr({base}, {attr!r})")
            taint = self._eval(node.args[0], frame)
            for extra in arg_taints[2:]:
                taint = taint.merge(extra)
            return taint

        if name in ("setattr", "builtins.setattr") and len(node.args) >= 3:
            base = dotted_name(node.args[0])
            attr_node = node.args[1]
            if base and isinstance(attr_node, ast.Constant) and isinstance(attr_node.value, str):
                frame.attr_taints.setdefault(base, {})[str(attr_node.value)] = arg_taints[2]
            return Taint()

        if name in ("compile", "builtins.compile"):
            first = arg_taints[0] if arg_taints else Taint()
            return first.with_code_object()

        if _is_sanitizer(name):
            return Taint()

        if name in STREAM_CONSTRUCTORS or name.rsplit(".", 1)[-1] in STREAM_CONSTRUCTOR_METHODS:
            return _stream_taint(frame.file, node.lineno, f"stream from {name}()")

        if _is_read_call(name):
            return _stream_taint(frame.file, node.lineno, f"contents read by {name}()")

        if _is_pass_through(name):
            taint = Taint()
            if isinstance(node.func, ast.Attribute):
                taint = taint.merge(self._eval(node.func.value, frame))
            for taint_arg in arg_taints:
                taint = taint.merge(taint_arg)
            for taint_kw in kw_taints.values():
                taint = taint.merge(taint_kw)
            return taint

        info = self.index.lookup(
            frame.module,
            name,
            frame.info.class_name if frame.info is not None else "",
            frame.param_types,
        )
        if info is not None:
            param_taints = self._bind_call_args(info, node, arg_taints, kw_taints, star_kw, frame)
            result = self._analyze_function(info, param_taints)
            if result.tainted:
                result = result.push("return", frame.file, node.lineno, f"return value of `{info.name}()`")
            return result

        if isinstance(node.func, ast.Attribute):
            taint = self._eval(node.func.value, frame)
            for taint_arg in arg_taints:
                taint = taint.merge(taint_arg)
            return taint
        return Taint()

    def _call_name(self, node: ast.Call, frame: _Frame) -> str:
        raw = dotted_name(node.func)
        if not raw:
            return ""
        if "." not in raw and raw in frame.aliases:
            return frame.aliases[raw]
        return resolve_dotted(frame.module, raw)

    def _bind_call_args(
        self,
        info: FunctionInfo,
        node: ast.Call,
        arg_taints: list[Taint],
        kw_taints: dict[str, Taint],
        star_kw: Sequence[tuple[ast.AST, Taint]],
        frame: _Frame,
    ) -> dict[str, Taint]:
        mapping: dict[str, Taint] = {}
        for index, param in enumerate(info.params):
            if index < len(arg_taints):
                mapping[param] = arg_taints[index].push(
                    "call", frame.file, node.lineno, f"argument `{param}` of `{info.name}()`"
                )
        for kw_name, taint in kw_taints.items():
            if kw_name in info.params:
                mapping[kw_name] = taint.push(
                    "call", frame.file, node.lineno, f"argument `{kw_name}` of `{info.name}()`"
                )
        kwarg_name = info.node.args.kwarg.arg if info.node.args.kwarg is not None else ""
        if kwarg_name and kwarg_name in info.params:
            merged = Taint()
            for _value_node, taint in star_kw:
                merged = merged.merge(taint)
            for kw_name, taint in kw_taints.items():
                if kw_name not in info.params:
                    merged = merged.merge(taint)
            if merged.tainted:
                mapping[kwarg_name] = merged.push(
                    "call", frame.file, node.lineno, f"keyword arguments of `{info.name}()`"
                )
        for param in info.params:
            if param not in mapping:
                mapping[param] = Taint() if _has_default(info, param) else self._default_param_taint(info, param)
        return self._apply_annotations(info, mapping)

    # -- sinks ------------------------------------------------------------

    def _check_sink(
        self,
        node: ast.Call,
        spec: SinkSpec,
        name: str,
        frame: _Frame,
        arg_taints: list[Taint],
        kw_taints: dict[str, Taint],
    ) -> None:
        taint = Taint()
        if spec.kwarg is not None and spec.kwarg in kw_taints:
            taint = kw_taints[spec.kwarg]
        elif spec.arg_index < len(arg_taints):
            taint = arg_taints[spec.arg_index]
        if not taint.tainted:
            return
        # The flag only lowers the bar for a weak source; it never makes a MEDIUM path
        # count where the sink asked for request-level taint.
        reported = taint.level >= spec.min_level or (self.include_weak and taint.level == WEAK)
        if not reported:
            return
        if spec.kind == "exec" and taint.code_object:
            # `exec(compile(src, ...))` runs a code object, so the taint we carry is the
            # taint of the *source text* that was compiled. Loading a config file is a
            # weak source and stays silent; compiling request data is a real injection,
            # so a code object needs a request-level source to be reported.
            if taint.level < STRONG:
                return
        steps = taint.steps + (Step("sink", frame.file, node.lineno, f"{name}() argument"),)
        key = (spec.rule_id, frame.file, node.lineno)
        if key in self._findings:
            return
        self._findings[key] = Finding(
            rule_id=spec.rule_id,
            title=spec.title.format(name=name),
            severity=spec.severity,
            category=EngineCategory.SAST,
            file_path=frame.file,
            line=node.lineno,
            column=node.col_offset + 1,
            description=spec.description.format(name=name),
            remediation=spec.remediation,
            cwe=spec.cwe,
            owasp=spec.owasp,
            confidence="HIGH" if taint.level >= STRONG else ("MEDIUM" if taint.level >= MEDIUM else "LOW"),
            weak=taint.level <= WEAK,
            snippet=_snippet(frame.module.lines, node.lineno),
            dataflow=[step.to_dict() for step in steps],
        )


# -- matching helpers -----------------------------------------------------


def _match_source(resolved: str) -> SourceSpec | None:
    if not resolved:
        return None
    for spec in SOURCES:
        if spec.suffix:
            if segments_match(resolved, spec.name):
                return spec
        elif resolved == spec.name:
            return spec
    for prefix, label in STRONG_CALL_PREFIXES:
        if resolved.startswith(prefix):
            return SourceSpec(prefix, STRONG, label)
    for prefix, label in WEAK_CALL_PREFIXES:
        if resolved.startswith(prefix):
            return SourceSpec(prefix, WEAK, label)
    return None


def _match_sink(name: str, node: ast.Call | None) -> SinkSpec | None:
    if not name:
        return None
    short = name.rsplit(".", 1)[-1]
    for spec in SINKS:
        matched = False
        for candidate in spec.names:
            if name == candidate or (spec.kind == "sql" and short == candidate):
                matched = True
                break
        if not matched:
            for prefix in spec.prefixes:
                if segments_match(name, prefix):
                    matched = True
                    break
        if not matched:
            continue
        if spec.kind == "subprocess" and not _shell_true(node):
            return None
        if spec.kind == "yaml" and _yaml_has_safe_loader(node):
            return None
        if spec.kind == "sql" and node is not None and _is_parameterized(node):
            return None
        return spec
    return None


def _is_parameterized(node: ast.Call) -> bool:
    """`execute(sql, params)` with a literal statement and a second argument."""
    if len(node.args) < 2 and not any(kw.arg in ("parameters", "params") for kw in node.keywords):
        return False
    first = node.args[0] if node.args else None
    return isinstance(first, ast.Constant) and isinstance(first.value, str)


def _shell_true(node: ast.Call | None) -> bool:
    if node is None:
        return False
    return any(
        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords
    )


def _yaml_has_safe_loader(node: ast.Call | None) -> bool:
    if node is None:
        return False
    for kw in node.keywords:
        if kw.arg == "Loader" and "Safe" in dotted_name(kw.value):
            return True
    return False


def _is_sanitizer(name: str) -> bool:
    return any(name == candidate or name.endswith("." + candidate) for candidate in SANITIZERS)


def _is_pass_through(name: str) -> bool:
    if any(name == candidate or name.endswith("." + candidate) for candidate in PASS_THROUGH_NAMES):
        return True
    return any(name.endswith(suffix) for suffix in PASS_THROUGH_SUFFIXES)


STREAM_CONSTRUCTORS = frozenset(
    {
        "open",
        "builtins.open",
        "io.open",
        "io.BytesIO",
        "io.StringIO",
        "BytesIO",
        "StringIO",
        "tempfile.NamedTemporaryFile",
        "tempfile.TemporaryFile",
        "tempfile.SpooledTemporaryFile",
        "gzip.open",
        "bz2.open",
        "lzma.open",
        "codecs.open",
        "os.fdopen",
    }
)

STREAM_CONSTRUCTOR_METHODS = frozenset({"open"})

READ_METHODS = frozenset({"read", "readline", "readlines", "read_text", "read_bytes"})


def _is_read_call(name: str) -> bool:
    short = name.rsplit(".", 1)[-1]
    return short in READ_METHODS and "." in name


def _stream_taint(file: str, line: int, label: str) -> Taint:
    return Taint(WEAK, (Step("source", file, line, label),))


def _has_default(info: FunctionInfo, param: str) -> bool:
    args = info.node.args
    positional = [a.arg for a in args.posonlyargs + args.args]
    defaults = args.defaults
    if defaults:
        start = len(positional) - len(defaults)
        if param in positional[start:]:
            return True
    kw_defaults = args.kw_defaults
    for kwarg, default in zip(args.kwonlyargs, kw_defaults, strict=False):
        if kwarg.arg == param and default is not None:
            return True
    return False


def _looks_like_class(annotation: str) -> bool:
    """A capitalised annotation name is treated as a class for method lookup."""
    tokens = [t for t in _annotation_tokens(annotation) if t]
    return bool(tokens) and tokens[-1][:1].isupper()


#: Decorator names that register a request handler.
ROUTE_DECORATORS = frozenset(
    {
        "route",
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
        "api_route",
        "websocket",
        "websocket_route",
    }
)

#: Django's urlconf helpers that bind a path to a view.
URL_PATTERN_FUNCTIONS = frozenset({"path", "re_path", "url"})

#: `<int:uid>` (Flask, Django 2+) and `{item_id}` (FastAPI, Starlette).
_PATH_PARAM_RE = re.compile(r"<(?:[A-Za-z_]+:)?([A-Za-z_][A-Za-z0-9_]*)>|\{([A-Za-z_][A-Za-z0-9_]*)\}")
_REGEX_GROUP_RE = re.compile(r"\(\?P<([A-Za-z_][A-Za-z0-9_]*)>")


def _path_literal(decorator: ast.Call) -> str | None:
    if decorator.args:
        first = decorator.args[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return first.value
    for kw in decorator.keywords:
        if kw.arg in ("rule", "path"):
            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                return kw.value.value
    return None


def _path_params(pattern: str) -> set[str]:
    names = {m.group(1) or m.group(2) for m in _PATH_PARAM_RE.finditer(pattern)}
    names.update(m.group(1) for m in _REGEX_GROUP_RE.finditer(pattern))
    return {name for name in names if name}


#: Annotations that only FastAPI/Starlette endpoints use for request data.
FASTAPI_MARKER_TOKENS = frozenset({"query", "body", "header", "form", "file", "depends", "cookie"})


def _is_fastapi_endpoint(info: FunctionInfo, path: str) -> bool:
    """`{id}` paths, `async def` handlers and FastAPI's parameter markers.

    Starlette and FastAPI fill every annotated endpoint parameter from the request;
    Flask only fills the ones named in the path. With no marker to go on, a path
    without braces and a plain `def` is treated as Flask, which is the conservative
    choice: it taints only the parameters the framework really passes.
    """
    if "{" in path or isinstance(info.node, ast.AsyncFunctionDef):
        return True
    for annotation in info.param_annotations.values():
        if _annotation_tokens(annotation) & FASTAPI_MARKER_TOKENS:
            return True
    return False


def _is_request_object(info: FunctionInfo, param: str) -> bool:
    return _annotation_tokens(info.param_annotations.get(param, "")) & REQUEST_OBJECT_TOKENS != set()


def _is_dependency(info: FunctionInfo, param: str) -> bool:
    return "depends" in _annotation_tokens(info.param_annotations.get(param, ""))


def _const_key(node: ast.AST) -> str | None:
    """The literal key of a subscript or dict entry, or None when it is dynamic."""
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, int, float, bool)):
        return str(node.value)
    return None


def _snippet(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()[:220]
    return ""


# -- public API -----------------------------------------------------------


def analyze_sources(
    sources: Iterable[tuple[str, Path, str]],
    include_weak: bool = True,
) -> ProjectIndex:
    """Analyse a whole project (``(rel_path, path, source)`` triples)."""
    index = ProjectIndex.from_sources(sources, include_weak=include_weak)
    index.analyse()
    return index


def analyze_file(
    path: Path,
    rel: str,
    source: str,
    include_weak: bool = True,
) -> list[Finding]:
    """Analyse a single file with no knowledge of its callers."""
    index = analyze_sources([(rel, path, source)], include_weak=include_weak)
    return index.findings_for(rel)


def dataflow_summary(finding: Finding) -> str:
    """One-line rendering of a finding's path, for the terminal and Markdown reports."""
    flow = finding.dataflow or []
    parts: list[str] = []
    for step in flow:
        label = str(step.get("label", ""))
        location = f"{step.get('file', '')}:{step.get('line', '')}"
        parts.append(f"{label} ({location})")
    return " -> ".join(parts)
