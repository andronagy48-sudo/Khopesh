"""Data-flow taint analysis for JavaScript and TypeScript (optional extra).

This is the JavaScript counterpart of :mod:`khopesh.engines.taint`: it answers the
same question - does attacker-controlled data reach a dangerous call, and through
which statements and functions - for ``.js``/``.ts`` sources. It needs
`tree-sitter <https://pypi.org/project/tree-sitter/>`_ and
``tree-sitter-javascript``, installed with ``pip install khopesh-sec[js]``. Without
them Khopesh keeps scanning JavaScript with the regular-expression rules in
:mod:`khopesh.engines.sast_engine`; nothing breaks, the findings are just line
matches with no path.

Taint levels are the ones from the Python engine: ``STRONG`` (request data),
``MEDIUM`` (``process.argv``), ``WEAK`` (``process.env``) and ``CLEAN``.

Coverage is deliberately small and documented in ``docs/taint.md``:

* sources ``req.query``, ``req.body``, ``req.params`` (also spelled ``request.*``),
  ``process.argv`` and ``process.env``;
* sinks ``eval()``, ``new Function()``, ``innerHTML``/``outerHTML`` assignment,
  ``document.write()`` and ``child_process`` ``exec``/``execSync``;
* sanitizers ``parseInt``, ``parseFloat``, ``Number``, ``escapeHtml`` and friends,
  ``DOMPurify.sanitize``;
* intra-procedural flow (assignments, template strings, ``+``, ternaries) and
  inter-procedural flow through local functions (arguments taint parameters, a
  returned tainted value taints the call).
"""

from __future__ import annotations

import importlib
import importlib.util
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from khopesh.engines.taint import CLEAN, MAX_PATH_STEPS, MEDIUM, STRONG, WEAK, Step
from khopesh.models import EngineCategory, Finding, Severity

JS_EXTENSIONS = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"})

#: Rule IDs the data-flow engine owns. When tree-sitter is available these three
#: pattern rules are replaced by data-flow findings with the same IDs, so a scan
#: never reports the same line twice and the rule IDs stay stable across installs.
JS_TAINT_RULE_IDS = frozenset({"KHOPESH-SAST-101", "KHOPESH-SAST-102", "KHOPESH-SAST-103"})

MAX_CALL_DEPTH = 4
MAX_ANALYSES = 2000


@dataclass(frozen=True, slots=True)
class _Spec:
    rule_id: str
    title: str
    severity: Severity
    description: str
    remediation: str
    cwe: str
    owasp: str
    threshold: int


_EVAL = _Spec(
    "KHOPESH-SAST-102",
    "Dynamic JavaScript execution via eval() or new Function()",
    Severity.HIGH,
    "Data that reaches `{name}` is executed as JavaScript code, which allows arbitrary code execution.",
    "Use `JSON.parse()` for structured data and avoid dynamic code evaluation.",
    "CWE-95",
    "A03:2021-Injection",
    MEDIUM,
)

_EXEC = _Spec(
    "KHOPESH-SAST-103",
    "Node.js child_process shell command execution",
    Severity.HIGH,
    "Data that reaches `{name}` is passed to a shell, which allows OS command injection.",
    "Use `execFile()` or `spawn()` with an argument array and `shell: false`.",
    "CWE-78",
    "A03:2021-Injection",
    MEDIUM,
)

_HTML = _Spec(
    "KHOPESH-SAST-101",
    "Unsanitized data written into the DOM (innerHTML / document.write)",
    Severity.HIGH,
    "Data that reaches `{name}` is parsed as HTML, which allows cross-site scripting.",
    "Assign to `textContent`, or sanitize untrusted HTML with `DOMPurify.sanitize()`.",
    "CWE-79",
    "A03:2021-Injection",
    MEDIUM,
)

_SANITIZERS = frozenset(
    {
        "parseInt",
        "parseFloat",
        "Number",
        "escapeHtml",
        "escapeHTML",
        "escapeHtmlText",
        "escapeHtmlEntities",
        "escape",
        "sanitize",
        "sanitizeHtml",
        "encodeURIComponent",
        "encodeURI",
        "he.encode",
    }
)

_SOURCE_PREFIXES: tuple[tuple[str, int], ...] = (
    ("req.query", STRONG),
    ("request.query", STRONG),
    ("req.body", STRONG),
    ("request.body", STRONG),
    ("req.params", STRONG),
    ("request.params", STRONG),
    ("req.cookies", STRONG),
    ("request.cookies", STRONG),
    ("process.argv", MEDIUM),
    ("process.env", WEAK),
)

_EXEC_OBJECTS = frozenset({"cp", "child_process", "childProcess", "childprocess", "shell", "sh"})


def tree_sitter_available() -> bool:
    """True when the optional ``[js]`` extra is importable.

    The modules are looked up with :mod:`importlib` rather than imported at module
    level: the default install has no tree-sitter, and a bare import would make the
    package unimportable (and a strict mypy run fail) for everyone without the extra.
    """
    try:
        return (
            importlib.util.find_spec("tree_sitter") is not None
            and importlib.util.find_spec("tree_sitter_javascript") is not None
        )
    except (ImportError, ValueError):  # pragma: no cover - depends on the environment
        return False


def unavailable_message() -> str:
    return (
        "JavaScript/TypeScript data-flow analysis is off: the optional parser is not installed. "
        "Install it with `pip install khopesh-sec[js]` (adds tree-sitter and tree-sitter-javascript). "
        "Falling back to the pattern rules for .js/.ts files."
    )


@dataclass(frozen=True, slots=True)
class _Taint:
    level: int = CLEAN
    steps: tuple[Step, ...] = ()

    def merge(self, other: _Taint) -> _Taint:
        if other.level > self.level:
            return other
        if self.level > other.level:
            return self
        if not self.steps:
            return other if other.steps else self
        return self


@dataclass
class _Frame:
    file: str
    params: dict[str, _Taint] = field(default_factory=dict)
    vars: dict[str, _Taint] = field(default_factory=dict)
    returns: list[_Taint] = field(default_factory=list)


class JSTaintAnalyzer:
    """One file's data-flow analysis. Build it with :func:`analyze_js_file`."""

    def __init__(self, rel: str, source: str, include_weak: bool = True) -> None:
        ts_module = importlib.import_module("tree_sitter")
        tsjs = importlib.import_module("tree_sitter_javascript")

        self.rel = rel
        self.source = source
        self.include_weak = include_weak
        self.lines = source.splitlines()
        self._parser = ts_module.Parser(ts_module.Language(tsjs.language()))
        self._functions: dict[str, Any] = {}
        self._all_functions: list[Any] = []
        self._findings: dict[tuple[str, int, str], Finding] = {}
        self._memo: dict[tuple[str, tuple[int, ...]], _Taint] = {}
        self._analyses = 0
        #: False when the parser could not read the file (TypeScript syntax the
        #: JavaScript grammar rejects, JSX, a syntax error). Callers then keep the
        #: pattern rules instead of trusting an empty flow result.
        self.parsed_cleanly = True

    # -- public ----------------------------------------------------------
    def run(self) -> list[Finding]:
        tree = self._parser.parse(self.source.encode("utf-8", errors="ignore"))
        root = tree.root_node
        self.parsed_cleanly = not root.has_error
        self._collect_functions(root)
        self._analyse_body(root, _Frame(file=self.rel), caller_steps=())
        # Every function body is also analysed once on its own: a handler passed to
        # `app.get()` has no local caller, and its own assignments still carry taint.
        # Clean parameters here mean a function only reports what it taints itself;
        # the tainted-parameter pass happens at each call site.
        for fn in self._all_functions:
            body = fn.child_by_field_name("body")
            if body is None:
                continue
            frame = _Frame(file=self.rel)
            if self._is_entry(fn):
                # Exported and top-level functions are called from code this scan
                # does not see, so their parameters are untrusted in the general
                # case: MEDIUM, exactly like the Python engine treats them.
                line = fn.start_point[0] + 1
                for pname in self._param_names(fn, fn.child_by_field_name("parameters")):
                    if pname:
                        step = Step(kind="source", file=self.rel, line=line, label=f"parameter {pname}")
                        frame.params[pname] = _Taint(MEDIUM, (step,))
            if body.type == "statement_block":
                self._analyse_body(body, frame, ())
            else:
                self._eval(body, frame, ())
        return list(self._findings.values())

    # -- collection ------------------------------------------------------
    def _collect_functions(self, node: Any) -> None:
        if node.type in {"function_declaration", "method_definition", "function", "arrow_function"}:
            self._all_functions.append(node)
            name = self._function_name(node)
            if name and name not in self._functions:
                self._functions[name] = node
        for child in node.named_children:
            self._collect_functions(child)

    def _function_name(self, node: Any) -> str:
        if node.type in {"function_declaration", "method_definition"}:
            name_node = node.child_by_field_name("name")
            return str(name_node.text.decode("utf-8", "ignore")) if name_node is not None else ""
        parent = node.parent
        if parent is not None and parent.type == "variable_declarator":
            name_node = parent.child_by_field_name("name")
            if name_node is not None and name_node.type == "identifier":
                return str(name_node.text.decode("utf-8", "ignore"))
        if parent is not None and parent.type == "pair":
            key = parent.child_by_field_name("key")
            if key is not None:
                return str(key.text.decode("utf-8", "ignore")).strip("'\"")
        return ""

    # -- statement walking -----------------------------------------------
    def _analyse_body(self, node: Any, frame: _Frame, caller_steps: tuple[Step, ...]) -> None:
        for child in node.named_children:
            self._statement(child, frame, caller_steps)

    def _statement(self, node: Any, frame: _Frame, caller_steps: tuple[Step, ...]) -> None:
        ntype = node.type
        if ntype in {"function_declaration", "class_declaration"}:
            return
        if ntype in {"lexical_declaration", "variable_declaration"}:
            for child in node.named_children:
                if child.type == "variable_declarator":
                    self._declare(child, frame, caller_steps)
            return
        if ntype == "assignment_expression":
            self._assignment(node, frame, caller_steps)
            return
        if ntype == "return_statement":
            value = node.child_by_field_name("argument") or (
                node.named_children[0] if node.named_children else None
            )
            if value is not None:
                frame.returns.append(self._eval(value, frame, caller_steps))
            return
        if ntype in {"expression_statement", "parenthesized_expression"}:
            for child in node.named_children:
                self._statement(child, frame, caller_steps)
            return
        if ntype in {
            "if_statement",
            "for_statement",
            "for_in_statement",
            "while_statement",
            "do_statement",
            "try_statement",
            "switch_statement",
            "block",
            "statement_block",
            "switch_case",
            "switch_default",
            "catch_clause",
            "labeled_statement",
            "else_clause",
            "finally_clause",
        }:
            self._analyse_body(node, frame, caller_steps)
            return
        # Anything else is an expression in statement position: evaluate it so
        # sinks inside it are still reported, but keep the frame unchanged.
        self._eval(node, frame, caller_steps)

    def _declare(self, node: Any, frame: _Frame, caller_steps: tuple[Step, ...]) -> None:
        name_node = node.child_by_field_name("name")
        value_node = node.child_by_field_name("value")
        if name_node is None or value_node is None:
            return
        taint = self._eval(value_node, frame, caller_steps)
        if name_node.type == "identifier":
            frame.vars[str(name_node.text.decode("utf-8", "ignore"))] = taint
        elif name_node.type == "object_pattern":
            # `const {query} = req;` - taint every destructured name with the object's taint.
            for child in name_node.named_children:
                if child.type == "shorthand_property_identifier_pattern":
                    frame.vars[str(child.text.decode("utf-8", "ignore"))] = taint
                elif child.type == "pair_pattern":
                    key = child.child_by_field_name("value")
                    if key is not None:
                        frame.vars[str(key.text.decode("utf-8", "ignore"))] = taint

    def _assignment(self, node: Any, frame: _Frame, caller_steps: tuple[Step, ...]) -> None:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            return
        taint = self._eval(right, frame, caller_steps)
        if left.type == "identifier":
            frame.vars[str(left.text.decode("utf-8", "ignore"))] = taint
            return
        if left.type == "member_expression":
            prop = left.child_by_field_name("property")
            prop_name = str(prop.text.decode("utf-8", "ignore")) if prop is not None else ""
            if prop_name in {"innerHTML", "outerHTML"}:
                self._report(_HTML, node, taint, caller_steps, label=f"{self._text(left)} = ...")
                return
            obj = left.child_by_field_name("object")
            if obj is not None and obj.type == "identifier":
                frame.vars[str(obj.text.decode("utf-8", "ignore"))] = _Taint()

    # -- expression evaluation -------------------------------------------
    def _eval(self, node: Any, frame: _Frame, caller_steps: tuple[Step, ...]) -> _Taint:
        ntype = node.type
        if ntype == "identifier":
            name = str(node.text.decode("utf-8", "ignore"))
            return frame.params.get(name) or frame.vars.get(name) or _Taint()
        if ntype in {"member_expression", "subscript_expression"}:
            return self._eval_member(node, frame, caller_steps)
        if ntype in {"string", "number", "true", "false", "null", "undefined", "regex", "this"}:
            return _Taint()
        if ntype == "template_string":
            out = _Taint()
            for child in node.named_children:
                if child.type == "template_substitution":
                    for inner in child.named_children:
                        out = out.merge(self._eval(inner, frame, caller_steps))
            return out
        if ntype == "binary_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            out = _Taint()
            if left is not None:
                out = out.merge(self._eval(left, frame, caller_steps))
            if right is not None:
                out = out.merge(self._eval(right, frame, caller_steps))
            return out
        if ntype == "ternary_expression":
            out = _Taint()
            for name in ("consequence", "alternative"):
                part = node.child_by_field_name(name)
                if part is not None:
                    out = out.merge(self._eval(part, frame, caller_steps))
            return out
        if ntype in {"parenthesized_expression", "await_expression", "unary_expression"}:
            for child in node.named_children:
                return self._eval(child, frame, caller_steps)
            return _Taint()
        if ntype == "call_expression":
            return self._eval_call(node, frame, caller_steps)
        if ntype == "new_expression":
            return self._eval_new(node, frame, caller_steps)
        if ntype == "assignment_expression":
            right = node.child_by_field_name("right")
            return self._eval(right, frame, caller_steps) if right is not None else _Taint()
        if ntype in {"array", "object", "arguments"}:
            out = _Taint()
            for child in node.named_children:
                out = out.merge(self._eval(child, frame, caller_steps))
            return out
        if ntype == "pair":
            value = node.child_by_field_name("value")
            return self._eval(value, frame, caller_steps) if value is not None else _Taint()
        return _Taint()

    def _eval_member(self, node: Any, frame: _Frame, caller_steps: tuple[Step, ...]) -> _Taint:
        text = self._text(node)
        base = text.split("[", 1)[0]
        for prefix, level in _SOURCE_PREFIXES:
            if base == prefix or base.startswith(prefix + ".") or base.startswith(prefix + "["):
                step = Step(kind="source", file=self.rel, line=node.start_point[0] + 1, label=base)
                return _Taint(level=level, steps=(step,))
        # `const q = req.query; eval(q.id)` - the object already carries taint.
        obj = node.child_by_field_name("object")
        if obj is not None:
            return self._eval(obj, frame, caller_steps)
        return _Taint()

    def _eval_call(self, node: Any, frame: _Frame, caller_steps: tuple[Step, ...]) -> _Taint:
        func = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        name = self._text(func) if func is not None else ""
        short = name.rsplit(".", 1)[-1]
        arg_nodes = [c for c in (args.named_children if args is not None else []) if c.type != "comment"]
        arg_taints = [self._eval(a, frame, caller_steps) for a in arg_nodes]
        first = arg_taints[0] if arg_taints else _Taint()

        if short in {"eval", "Function"} and name in {"eval", "Function", "window.eval", "global.eval"}:
            self._report(_EVAL, node, first, caller_steps, label=f"{name}()")
            return _Taint()
        if short in {"write", "writeln"} and name.endswith("document.write") or name == "document.write":
            self._report(_HTML, node, first, caller_steps, label="document.write()")
            return _Taint()
        if short in {"exec", "execSync"} and self._is_child_process(name):
            self._report(_EXEC, node, first, caller_steps, label=f"{name}()")
            return _Taint()
        if short in _SANITIZERS or name.endswith(".sanitize"):
            return _Taint()
        if short in self._functions:
            return self._call_local(short, arg_taints, node, caller_steps)
        return _Taint()

    def _eval_new(self, node: Any, frame: _Frame, caller_steps: tuple[Step, ...]) -> _Taint:
        ctor = node.child_by_field_name("constructor")
        args = node.child_by_field_name("arguments")
        name = self._text(ctor) if ctor is not None else ""
        arg_nodes = list(args.named_children) if args is not None else []
        arg_taints = [self._eval(a, frame, caller_steps) for a in arg_nodes]
        if name.rsplit(".", 1)[-1] == "Function":
            self._report(_EVAL, node, arg_taints[0] if arg_taints else _Taint(), caller_steps, label="new Function()")
        return _Taint()

    def _is_child_process(self, name: str) -> bool:
        parts = name.split(".")
        if len(parts) == 1:
            return True  # bare exec()/execSync() is the child_process import in Node
        return any(part in _EXEC_OBJECTS for part in parts[:-1]) or "child_process" in name

    # -- inter-procedural -------------------------------------------------
    def _call_local(
        self,
        name: str,
        arg_taints: list[_Taint],
        call_node: Any,
        caller_steps: tuple[Step, ...],
    ) -> _Taint:
        levels = tuple(t.level for t in arg_taints)
        key = (name, levels)
        if key in self._memo:
            return self._memo[key]
        if len(caller_steps) >= MAX_CALL_DEPTH or self._analyses >= MAX_ANALYSES:
            return _Taint()
        self._analyses += 1
        fn = self._functions[name]
        params_node = fn.child_by_field_name("parameters")
        param_names = self._param_names(fn, params_node)
        call_step = Step(
            kind="call",
            file=self.rel,
            line=call_node.start_point[0] + 1,
            label=f"{name}()",
        )
        steps = (call_step,)
        frame = _Frame(file=self.rel)
        for idx, pname in enumerate(param_names):
            if idx < len(arg_taints) and arg_taints[idx].level > CLEAN:
                frame.params[pname] = _Taint(arg_taints[idx].level, arg_taints[idx].steps + steps)
        body = fn.child_by_field_name("body")
        if body is not None:
            if body.type == "statement_block":
                self._analyse_body(body, frame, steps)
            else:  # arrow function with an expression body
                frame.returns.append(self._eval(body, frame, steps))
        out = _Taint()
        for ret in frame.returns:
            out = out.merge(ret)
        self._memo[key] = out
        return out

    def _is_entry(self, fn: Any) -> bool:
        node = fn.parent
        while node is not None and node.type in {"variable_declarator", "lexical_declaration", "export_statement"}:
            if node.type == "export_statement":
                return True
            node = node.parent
        return node is not None and node.type == "program"

    def _param_names(self, fn: Any, params_node: Any) -> list[str]:
        if params_node is None:
            return []
        if params_node.type == "identifier":  # `x => ...`
            return [str(params_node.text.decode("utf-8", "ignore"))]
        names: list[str] = []
        for child in params_node.named_children:
            if child.type == "identifier":
                names.append(str(child.text.decode("utf-8", "ignore")))
            elif child.type == "assignment_pattern":
                left = child.child_by_field_name("left")
                if left is not None:
                    names.append(str(left.text.decode("utf-8", "ignore")))
            elif child.type in {"object_pattern", "array_pattern"}:
                names.append("")  # positional slot kept, destructured params are not tracked
        return names

    # -- reporting --------------------------------------------------------
    def _report(
        self,
        spec: _Spec,
        node: Any,
        taint: _Taint,
        caller_steps: tuple[Step, ...],
        label: str,
    ) -> None:
        if taint.level < spec.threshold and not (self.include_weak and taint.level == WEAK):
            return
        line = node.start_point[0] + 1
        key = (spec.rule_id, line, label)
        existing = self._findings.get(key)
        if existing is not None and _level_of(existing) >= taint.level:
            return
        sink_step = Step(kind="sink", file=self.rel, line=line, label=label)
        steps: list[Step] = [*taint.steps][: MAX_PATH_STEPS - 1]
        steps.append(sink_step)
        snippet = self.lines[line - 1].strip()[:220] if 1 <= line <= len(self.lines) else ""
        self._findings[key] = Finding(
            rule_id=spec.rule_id,
            title=spec.title,
            severity=spec.severity,
            category=EngineCategory.SAST,
            file_path=self.rel,
            line=line,
            column=node.start_point[1] + 1,
            description=spec.description.format(name=label),
            remediation=spec.remediation,
            cwe=spec.cwe,
            owasp=spec.owasp,
            confidence="HIGH" if taint.level >= STRONG else ("MEDIUM" if taint.level >= MEDIUM else "LOW"),
            weak=taint.level <= WEAK,
            snippet=snippet,
            dataflow=[step.to_dict() for step in steps],
        )

    def _text(self, node: Any) -> str:
        raw = node.text.decode("utf-8", "ignore")
        return re.sub(r"\s+", "", raw)


def _level_of(finding: Finding) -> int:
    """Taint level a reported finding came from, so a better path can replace a weaker one."""
    return {"HIGH": STRONG, "MEDIUM": MEDIUM, "LOW": WEAK}.get(finding.confidence, CLEAN)


def analyze_js_source(
    rel: str,
    source: str,
    include_weak: bool = True,
) -> tuple[list[Finding], bool]:
    """Analyse one source string. Returns ``(findings, parsed_cleanly)``."""
    if not tree_sitter_available():
        return [], False
    try:
        analyzer = JSTaintAnalyzer(rel, source, include_weak=include_weak)
        findings = analyzer.run()
    except Exception:  # pragma: no cover - a parser crash must never fail a scan
        return [], False
    return findings, analyzer.parsed_cleanly


def analyze_js_file(
    path: Path,
    rel: str,
    source: str | None = None,
    include_weak: bool = True,
) -> list[Finding]:
    """Analyse one JavaScript/TypeScript file, or return ``[]`` when the extra is missing."""
    if not tree_sitter_available():
        return []
    if source is None:
        try:
            source = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []
    findings, _ = analyze_js_source(rel, source, include_weak=include_weak)
    return findings
