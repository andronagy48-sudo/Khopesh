# Taint analysis (data-flow SAST)

`khopesh scan` answers a different question than a pattern matcher does. A pattern
rule asks *is there an `eval()` here?*; the taint engine asks *does data the program
does not control reach this `eval()`, and how did it get there?* Only the second
question is reported, and every finding carries the path that answers it.

The engine is `khopesh/engines/taint.py`. It is Python-only: JavaScript and
TypeScript are still matched with the regular expressions in
`khopesh/engines/sast_engine.py`.

```text
[CRITICAL] KHOPESH-SAST-006 [CWE-89] SQL injection via a tainted query string
           at app.py:15
           | return conn.execute(query).fetchall()
           Data flow: parameter `username` of `find_user()` (app.py:12) -> conn.execute() argument (app.py:15)
```

## Taint levels

| Level | Meaning | Reported |
| --- | --- | --- |
| `STRONG` | Request data, network responses, stdin: an attacker chooses the value. | always |
| `MEDIUM` | A parameter of a function with no caller in the scan, `sys.argv`, or a global that is never assigned in the module. Untrusted in the general case, unknown in this one. | always |
| `WEAK` | Local file contents, environment variables, stream objects. Configuration the operator controls. | in their own section, LOW confidence, not scored (`--no-weak-sources` hides them) |
| `CLEAN` | Literals, sanitised values, results of functions that are not known sources. | never |

Every sink declares the lowest level that makes it a finding, so a library that takes
a file path as a parameter is not reported for opening it, while
`open(request.args["path"])` is.

## Sources

| Source | Level |
| --- | --- |
| `request.args`, `.form`, `.values`, `.json`, `.data`, `.cookies`, `.headers`, `.files`, `.stream`, `.query_string`, `.get_json()`, `.get_data()` (Flask) | STRONG |
| `request.GET`, `.POST`, `.body`, `.META`, `.FILES`, `.COOKIES` (Django) | STRONG |
| `request.query_params`, `.path_params` (Starlette/FastAPI) | STRONG |
| `input()`, `raw_input()`, `sys.stdin` | STRONG |
| `requests.*`, `httpx.*`, `aiohttp.*`, `urllib.request.*`, `http.client.*`, `socket.recv()` | STRONG |
| A route parameter named in the path (`@app.route('/ping/<host>')`, `path('user/<int:uid>', views.user)`, `@app.get('/items/{id}')`) | STRONG |
| `sys.argv` | MEDIUM |
| A parameter with no caller in the scan | MEDIUM |
| A global name that is neither assigned in its module nor imported | MEDIUM |
| `os.environ`, `os.getenv()` | WEAK |
| `open(...)`, `io.BytesIO`, `io.StringIO`, `tempfile.*`, `.read()`, `.read_text()`, `json.load()` | WEAK |

An import is expanded before matching, so `from flask import request` and
`from os import system as run_shell` resolve to the same names as the dotted form.

## Framework routes

A view function is never called from inside the project, so on its own its parameters
would only be `MEDIUM` ("an uncalled function"). The engine finds the handlers a web
framework calls and marks the parameters the framework fills from the request as
`STRONG`, which is what makes a path from the URL to a sink visible:

```python
@app.route("/hosts/<host>/ping")
def ping(host):                      # `host` comes from the URL
    return os.system("ping -c 1 " + host)
```

| Framework | What is recognised | Parameters treated as request data |
| --- | --- | --- |
| Flask | `@app.route`, `@bp.route`, `@app.get/post/put/patch/delete`, any decorator whose first argument is a path starting with `/` | the parameters named in the path (`<host>`, `<int:uid>`) |
| Django | `path("user/<int:uid>", views.user)` and `re_path(r"^item/(?P<name>\w+)$", views.item)` in any module; the view is resolved through the import that names it | the parameters named in the pattern |
| FastAPI / Starlette | `@app.get("/items/{item_id}")`, `@router.post(...)`, any path with `{...}`, an `async def` handler, or a parameter annotated `Query`/`Body`/`Path`/`Header`/`Form`/`File`/`Cookie` | every parameter except the request object itself (`request: Request`) and `Depends(...)` |

Once the parameter is a source, the rest is the normal engine: it follows the value
through helpers, attributes and returns to the sink.

Route modelling has limits:

- **Django class-based views are not followed.** `path("x/<int:pk>", UserView.as_view())`
  is skipped: the path is not linked to the class's `get`/`post` methods.
- **`include(...)` and blueprint prefixes are not resolved.** A path in a urlconf that is
  included from another urlconf is still read where it is written, but the parent prefix
  is ignored, which does not change which parameter names are tainted.
- **Only parameters named in the path.** A Flask handler's other parameters stay `MEDIUM`,
  because Flask would not pass them anyway.
- **`Depends(...)` parameters are not tainted.** A dependency can read the request, but
  following it would mean evaluating the dependency function for every endpoint; it is
  treated as clean, so a value that arrives only through a dependency is missed.
- **`**kwargs` handlers are not covered.** A Flask view declared `def view(**kwargs)`
  receives the path parameters in `kwargs`, which the engine does not bind.

## Sinks

| Rule | Sink | Argument | Minimum level |
| --- | --- | --- | --- |
| `KHOPESH-SAST-001` | `eval`, `exec` | first | MEDIUM |
| `KHOPESH-SAST-002` | `os.system`, `os.popen`, `os.spawn*`, `commands.getoutput` | first | MEDIUM |
| `KHOPESH-SAST-003` | `subprocess.run/call/check_call/check_output/Popen` with `shell=True` | command | MEDIUM |
| `KHOPESH-SAST-004` | `pickle.load(s)`, `marshal.load(s)`, `dill.load(s)`, `shelve.open` | payload | MEDIUM |
| `KHOPESH-SAST-005` | `yaml.load`, `yaml.load_all` without `SafeLoader` | document | MEDIUM |
| `KHOPESH-SAST-006` | `cursor.execute/executemany/executescript/raw` | query | MEDIUM |
| `KHOPESH-SAST-011` | `open`, `os.remove/unlink/rmdir`, `shutil.rmtree` | path | STRONG |
| `KHOPESH-SAST-012` | `render_template_string`, `Template`, `Environment.from_string` | template | STRONG |

`execute(sql, params)` with a literal statement is parameterised and is not a finding.
`subprocess` without `shell=True` is not a finding. `yaml.load(..., Loader=SafeLoader)`
is not a finding.

## Sanitisers

Passing a value through one of these makes it `CLEAN`:

- numeric or structural casts: `int()`, `float()`, `bool()`, `len()`, `uuid.UUID()`,
  `ipaddress.ip_address()`, `socket.inet_aton()`, `ast.literal_eval()`
- output encoders: `shlex.quote()`, `html.escape()`, `markupsafe.escape()`,
  `bleach.clean()`, `urllib.parse.quote()`, `json.dumps()`,
  `werkzeug.utils.secure_filename()`
- path basename: `os.path.basename()`, `pathlib.Path.name`
- an allow-list guard: `if value not in ALLOWED: raise ...` (the name is clean after
  the `if` when the body exits, and inside the body when the test is `value in ALLOWED`)
- parameterised queries: `execute("... ?", (value,))`

## The path

Every taint finding carries `dataflow`, an ordered list of steps. In JSON:

```json
"dataflow": [
  {"kind": "source", "file": "app.py", "line": 12, "label": "parameter `username` of `find_user()`"},
  {"kind": "call",   "file": "app.py", "line": 20, "label": "argument `name` of `_archive_cmd()`"},
  {"kind": "return", "file": "app.py", "line": 20, "label": "return value of `_archive_cmd()`"},
  {"kind": "field",  "file": "app.py", "line": 21, "label": "attribute `self.cmd`"},
  {"kind": "sink",   "file": "app.py", "line": 21, "label": "os.system() argument"}
]
```

Step kinds are `source`, `call` (an argument handed to a function), `return` (a value
coming back from one), `field` (a class attribute read) and `sink`.

The same path is printed under the finding in the terminal and Markdown reports, shown
in the HTML dashboard, and exported to SARIF as a `codeFlow` so GitHub code scanning
draws it on the diff. `confidence` is `HIGH` when the path starts at a `STRONG`
source and `MEDIUM` when it starts at a function parameter or an unknown global.

## How it works

1. **Index.** Every `.py` file in the scan is parsed once. Imports, functions, methods
   and classes are collected into one `ProjectIndex`, and every call is resolved to
   the function it refers to (by module, class, or the parameter's annotation type),
   which builds the call graph.
2. **Entry points.** Analysis starts at functions nothing in the project calls, with
   every parameter at `MEDIUM`. Functions that do have callers are analysed from
   those call sites instead, with the taint the caller actually passes. A function
   left unvisited (a recursion cycle with no outside caller) is analysed as an entry
   point too.
3. **Frames.** Each function is walked statement by statement with an environment
   mapping every variable to a `Taint`, plus two field maps:
   * **attributes** — `self.command` and `obj.path` are tracked per field. A class's
     attributes are seeded from its `__init__` (and from any method that assigns one),
     so a command stored on the instance in the constructor keeps its path when `run()`
     executes it, and a literal default stays clean.
   * **literal keys** — `{"safe": "ls", "user": f"cat {x}"}` keeps the two entries
     apart, so reading `commands["safe"]` is clean while `commands["user"]` carries the
     path. A key that is not a literal falls back to the merged taint of every entry.

   Assignments, augmented assignments, `if`/`else` merges, loops, `with`, `try` and
   `match` are handled; a call to a local function passes the argument taints into it
   and takes its return taint back.
4. **Sinks.** A call that matches the sink table is checked against the taint of the
   sensitive argument. If the level is high enough and the sink's extra conditions
   hold (`shell=True`, no `SafeLoader`, ...) a finding is recorded, once per
   `(rule, file, line)` no matter how many callers reach it.
5. **Report.** Findings are attributed to the file the sink is in, even when the
   source is in another file.

Recursion is guarded (a function already on the stack returns its argument taint
instead of descending again), and the whole run stops descending after 20,000
function analyses.

## What is not covered

These are the boundaries, not a roadmap. They are the cases where the engine stays
silent even though a human might not.

- **Python only.** JavaScript/TypeScript, Go, Java and everything else are still
  pattern rules with no data-flow. A tainted `eval()` in a `.js` file is reported
  because the pattern is dangerous, not because a path was found.
- **A compiled code object needs a request-level source.** `compile(src, ...)` returns a
  code object, and the engine keeps the taint of `src` on it. So
  `exec(compile(request.args["code"], "<x>", "exec"))` is reported (HIGH), while
  `exec(compile(f.read(), path, "exec"))` is not: the source is a local file, a weak
  source. That is why Flask's `Config.from_pyfile`, Gunicorn's config loader and
  Jinja's `Template.from_code` are silent without being special-cased.
  `Template.from_string(request.args["tpl"])` is reported by `KHOPESH-SAST-012`
  regardless, because the template text itself is the payload.
- **File contents, environment variables and stream objects are weak sources.** They are
  reported, but in their own section at `confidence: LOW`, marked `weak`, excluded from the
  posture score and from `--fail-on`, and counted separately in the report and the benchmark.
  `--no-weak-sources` hides them entirely. They stay separate because in every real
  repository we measured they are configuration the operator controls (`PYTHONSTARTUP`, a
  bytecode cache file, a template directory), and a tool that mixes them into the main list
  reports every library that loads a config file. A request source is `HIGH`, an uncalled
  parameter `MEDIUM`.
- **Field tracking has limits.** `getattr(obj, "name")` and `setattr(obj, "name", value)`
  are followed when the name is a string literal; a computed name is not. Attributes are
  tracked per class and per local object, not per instance: two instances of the same class share one attribute map, so
  a class whose constructor sometimes gets a tainted value is reported for every
  method that reads that field. Attribute state is flow-insensitive across branches (a
  value assigned in any branch counts for the whole function), `getattr`/`setattr` and
  `**kwargs` are not followed, and `b = a; b.field = tainted` does not taint
  `a.field`. Attributes of a whole-value tainted object keep the taint, so
  `request.args.get("x").strip()` stays tainted.
- **Only literal dict keys are tracked.** `d["user"]` is per-key; `d[key]`,
  `d.get(key)` and iteration fall back to the merged taint of every entry, so one
  tainted value taints all of those reads. Lists and tuples are summarised as one
  value.
- **No path sensitivity beyond allow-list guards.** `if len(x) > 10: ...` does not
  sanitise `x`; only the guards listed above do. Loops are analysed once, not unrolled.
- **Unknown calls return clean data.** `pickle.loads(third_party.fetch(url))` is not
  reported unless `third_party.fetch` is a known source prefix or a function in the
  scan. The known prefixes are listed under Sources; adding another library is one
  line in `SOURCES`.
- **`**kwargs` is followed as one value.** `f(cmd=tainted)` and `f(**{"cmd": tainted})` both
  taint the matching parameter, and a `**kwargs` parameter receives the merged taint of the
  extra keywords, so `os.system(kw["cmd"])` inside the callee is reported. It is one value,
  not per-key: a callee that reads `kw["safe"]` after receiving one tainted keyword is
  reported too. `*args` is not mapped to the remaining positional parameters.
- **Projects above 400 Python modules are analysed file by file.** Callers in other
  files are then unknown, which costs precision on cross-file paths (it does not
  invent findings).
- **The weak-hash rule (`KHOPESH-SAST-007`) is name-based.** MD5/SHA-1 is reported when
  the surrounding names say it protects a secret (`password`, `token`, `sign`,
  `auth`, ...) and not when they say cache key, ETag or filename. A password hash in a
  function called `f()` with an argument called `x` is missed.

## JavaScript and TypeScript (optional)

JavaScript data flow needs the optional parser extra:

```bash
pip install khopesh-sec[js]
```

Without it, `.js`/`.ts` files are still scanned by the pattern rules, and a scan that
contains JavaScript prints one warning saying so. Nothing else changes.

With it installed, three sinks are reported from a real path instead of a line match,
with the same rule IDs as before:

| Rule | Sink | Threshold |
| --- | --- | --- |
| KHOPESH-SAST-102 | `eval(x)`, `new Function(x)` | MEDIUM |
| KHOPESH-SAST-103 | `child_process.exec(x)`, `execSync(x)` | MEDIUM |
| KHOPESH-SAST-101 | `el.innerHTML = x`, `el.outerHTML = x`, `document.write(x)` | MEDIUM |

Sources: `req.query`, `req.body`, `req.params`, `req.cookies` (and the `request.*`
spellings) are `STRONG`; `process.argv` is `MEDIUM`; `process.env` is `WEAK`, so it is
reported in the weak-source section at LOW confidence and hidden by `--no-weak-sources`.

Sanitisers clear taint: `parseInt`, `parseFloat`, `Number`, `escape`, `escapeHtml` (and
similar names), `encodeURIComponent`, `DOMPurify.sanitize` and any `*.sanitize()` call.

Flow follows assignments, template strings, `+`, ternaries and destructuring inside a
function, and crosses local functions in both directions: an argument taints the
parameter, and a returned tainted value taints the call. A parameter of an exported or
top-level function is `MEDIUM` (untrusted in the general case, since its callers are
outside the scan), which is how a library helper that passes its argument to `exec` is
still reported.

Not covered, and not claimed: property-level tracking through objects, class fields and
`this`, promises and `async` ordering, `dangerouslySetInnerHTML`, `res.send`/template
engines, `vm.runInNewContext`, `execFile`/`spawn` argument arrays (safe by design), and
TypeScript/JSX syntax the JavaScript grammar cannot parse. A file the parser cannot read
cleanly falls back to the pattern rules for every rule, so a TypeScript file keeps its
old behaviour instead of silently reporting nothing.

The pattern rules that share a rule ID with the flow engine are skipped only on the lines
the flow engine explained, so a sink fed by a parameter keeps being reported, and
`eval("1 + 1")` - a literal, nothing flows in - stops being a finding.

## Measured effect

The public repositories in `benchmark/real_world/` are the acceptance test. Before
the engine, the SAST rules produced eight false positives on Flask and Jinja, all of
them a dangerous call with no path to it:

| Repository | Location | Call | Why it was wrong |
| --- | --- | --- | --- |
| flask | `src/flask/cli.py:1022` | `eval(compile(...))` | runs the developer's own `PYTHONSTARTUP` file |
| flask | `src/flask/config.py:209` | `exec(compile(...))` | executes a config file the developer points Flask at |
| flask | `src/flask/sessions.py:281` | `hashlib.sha1` | HMAC digest for signed cookies, not a password hash |
| jinja | `src/jinja2/bccache.py:71` | `pickle.load` | reads Jinja's own bytecode cache file |
| jinja | `src/jinja2/bccache.py:77` | `marshal.load` | same cache file |
| jinja | `src/jinja2/debug.py:126` | `exec` | executes a code object already in memory |
| jinja | `src/jinja2/environment.py:1225` | `exec` | executes a compiled template |
| jinja | `src/jinja2/loaders.py:653` | `sha1` | builds a cache-key filename |

All eight are gone, and the true positives on `examples/vulnerable-app` and
`OWASP/NodeGoat` are unchanged. On the in-house corpus
(`benchmark/run_sast_benchmark.py`) precision went from 91.2% to 100% and recall from
81.6% to 92.9%, because the inter-procedural cases the old rules guessed at are now
followed properly. Eight corpus files were added for the field-sensitive,
compiled-code and route cases: a command stored on the instance and run by another method
(`CWE-78`), the same shape with a literal default (`none`), a dict of queries where
only one key is interpolated (`CWE-89`), the same with a parameterised read (`none`),
`exec(compile(request.args[...]))` (`CWE-95`), `exec(compile(f.read(), ...))` (`none`),
a Flask route whose path parameter reaches `os.system` (`CWE-78`) and the same route with
a literal command (`none`). Python-only precision stays at 100% and recall rises to 91.4%.

Route modelling changed none of those numbers: those four repositories are libraries, so
they register no handlers of their own. It is covered by `tests/test_routes.py` instead,
with a handler per framework that reaches a sink and one that does not.

### Eight repositories, including JavaScript

The benchmark grew to eight public repositories, four of them new for the JavaScript
engine: `appsecco/dvna` (a deliberately vulnerable Node app), `pallets/itsdangerous`,
`encode/starlette` and `pallets/werkzeug`.

| Repository | Findings at MEDIUM+ | True positive | False positive | Weak-source LOW |
| --- | ---: | ---: | ---: | ---: |
| psf/requests | 0 | 0 | 0 | 0 |
| pallets/flask | 0 | 0 | 0 | 1 |
| pallets/jinja | 3 | 3 | 0 | 2 |
| OWASP/NodeGoat | 11 | 11 | 0 | 0 |
| appsecco/dvna | 3 | 3 | 0 | 0 |
| pallets/itsdangerous | 3 | 3 | 0 | 0 |
| encode/starlette | 26 | 26 | 0 | 0 |
| pallets/werkzeug | 1 | 0 | 1 | 1 |

47 findings at MEDIUM+, 46 true positives, one false positive (97.9% precision), and four
weak-source findings in their own column, never added to the count.

The one false positive is `src/werkzeug/debug/shared/debugger.js:273`, `tmp.innerHTML =
data`, where `data` is the server's own response to the command the developer typed into
Werkzeug's debugger console. The JavaScript flow engine does not model `fetch()`, so no
path exists and the pattern rule reports the line with no path - which is exactly the
class of finding the Python engine removed and the JavaScript one cannot yet. The
`innerHTML` rule stays in the pattern set for sinks fed by a parameter or an unmodelled
call, so this is the price of that recall.

Starlette's 26 findings are all CI/CD rules (an action pinned to a tag rather than a
commit SHA, workflows without a `permissions` block), reviewed as true positives under
the same rule definition applied to Jinja and NodeGoat. dvna's two SAST findings are the
app's own command-injection and code-injection exercises.

### What the JavaScript engine caught

On dvna it reports `exec('ping -c 2 ' + req.body.address)` and `mathjs.eval(req.body.eqn)`
with a source-to-sink path. Minified bundles (`*.min.js`, `*.bundle.js`) are skipped
before analysis: they are somebody else's code with no readable line to point at, and on
dvna they were five false positives.

Weak-source findings across the eight: one in Flask, two in Jinja's bytecode cache and one
in werkzeug (`open(path, "rb")` in `utils.py`). They are listed in
`benchmark/real_world/results.md` under their own heading and are not part of the counts
above.

Run it yourself:

```bash
khopesh scan . --json report.json     # every taint finding has a "dataflow" list
khopesh scan . --no-weak-sources      # hide the config-file / env-var section
python benchmark/run_real_world_benchmark.py --repo pallets/flask --repo pallets/jinja \
  --repo appsecco/dvna --repo encode/starlette --markdown /tmp/results.md
```

## Extending it

A new source is one line in `SOURCES` (name, level, label). A new sink is one entry in
`SINKS` (rule id, names, argument, minimum level, CWE). A new sanitiser is one name in
`SANITIZERS`. `tests/test_taint.py` has a case for each behaviour, including the Flask
and Jinja patterns above, so a change that re-introduces one of those false positives
fails the suite.
