# Rule reference - Khopesh (khopesh-sec)

Every finding Khopesh emits has a stable rule id (`KHOPESH-<ENGINE>-<NUMBER>`), a
severity, and a CWE. Use the rule id in an inline suppression
(`# khopesh: ignore[KHOPESH-SAST-006]`), in a `--baseline` review, or when opening
an issue.

Severity is a property of the rule. `--fail-on` compares against it, and the
posture score weights it (see [scoring.md](scoring.md)).

**Policy** marks hygiene rules that are not vulnerabilities. Policy findings are
listed in the report but excluded from the score and from `--fail-on`.

---

## SAST — Python (AST + data-flow)

Rules 001–006, 011 and 012 are taint rules: they fire only when data from a source
reaches the sink, and every finding carries the path in `dataflow`. Sources, sinks,
sanitisers, taint levels and the exact coverage boundaries are in
[taint.md](taint.md).

| Rule | Severity | CWE | Title |
| --- | --- | --- | --- |
| KHOPESH-SAST-001 | CRITICAL | CWE-95 | `eval()` / `exec()` on a string that external data reaches. For `exec(compile(src, ...))` the source text `src` is what is traced, so request data compiled and run is reported while a config file is not |
| KHOPESH-SAST-002 | HIGH | CWE-78 | OS command injection: tainted data reaches `os.system()` / `os.popen()` / `os.spawn*()` |
| KHOPESH-SAST-003 | HIGH | CWE-78 | `subprocess` with `shell=True` and a tainted command |
| KHOPESH-SAST-004 | CRITICAL | CWE-502 | Unsafe deserialisation: tainted data reaches `pickle` / `marshal` / `dill` |
| KHOPESH-SAST-005 | HIGH | CWE-502 | Unsafe YAML deserialisation without `SafeLoader`, on a tainted document |
| KHOPESH-SAST-006 | CRITICAL | CWE-89 | SQL injection: the query string passed to `.execute()` is built from external data |
| KHOPESH-SAST-007 | MEDIUM | CWE-327 | Weak cryptographic hash (MD5/SHA1) whose surrounding names say it protects a secret |
| KHOPESH-SAST-008 | HIGH | CWE-295 | TLS certificate verification disabled (`verify=False`) |
| KHOPESH-SAST-009 | HIGH | CWE-489 | Application server started with `debug=True` |
| KHOPESH-SAST-010 | MEDIUM | CWE-377 | Insecure temporary file creation via `mktemp()` |
| KHOPESH-SAST-011 | HIGH | CWE-22 | Path traversal: a request-level path reaches `open()` / `os.remove()` / `shutil.rmtree()` |
| KHOPESH-SAST-012 | HIGH | CWE-1336 | Template injection: request data reaches `render_template_string()` / `Template()` |

## SAST — JavaScript / TypeScript (patterns)

| Rule | Severity | CWE | Title |
| --- | --- | --- | --- |
| KHOPESH-SAST-101 | HIGH | CWE-79 | DOM XSS sink: `dangerouslySetInnerHTML`, dynamic `innerHTML`, `document.write` |
| KHOPESH-SAST-102 | HIGH | CWE-95 | Dynamic JS execution via `eval()` or `new Function()` |
| KHOPESH-SAST-103 | HIGH | CWE-78 | `child_process.exec` / `execSync` with a dynamic command |
| KHOPESH-SAST-104 | HIGH | CWE-295 | TLS validation disabled (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `rejectUnauthorized: false`) |

## Secrets

| Rule | Severity | CWE | Title |
| --- | --- | --- | --- |
| KHOPESH-SEC-001 | CRITICAL | CWE-798 | AWS access key id |
| KHOPESH-SEC-002 | CRITICAL | CWE-798 | GitHub personal access / fine-grained token |
| KHOPESH-SEC-003 | CRITICAL | CWE-798 | Stripe live secret key |
| KHOPESH-SEC-004 | CRITICAL | CWE-798 | Private key block |
| KHOPESH-SEC-005 | HIGH | CWE-798 | Slack bot / webhook token |
| KHOPESH-SEC-006 | HIGH | CWE-798 | Server secret exposed to the frontend (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`) |
| KHOPESH-SEC-007 | HIGH | CWE-798 | High-entropy hardcoded secret assignment |

## SCA — dependencies

| Rule | Severity | CWE | Title |
| --- | --- | --- | --- |
| KHOPESH-SCA-001 | from CVSS | CWE-1395 | Pinned or locked dependency with known advisories. One finding per dependency, listing every advisory and the highest fixed version |
| KHOPESH-SCA-002 | from CVSS | CWE-1395 | Same, from the live OSV.dev API (one finding per dependency) |
| KHOPESH-SCA-003 | LOW · **policy** | CWE-1395 | Unpinned floor (`pkg>=x.y`) that still allows vulnerable releases. One finding per dependency, not scored |

Supported manifests and lockfiles: `requirements*.txt`, `pyproject.toml`,
`poetry.lock`, `uv.lock`, `Pipfile.lock`, `package-lock.json`, `yarn.lock`,
`pnpm-lock.yaml`.

## Config — containers and web config

| Rule | Severity | CWE | Title |
| --- | --- | --- | --- |
| KHOPESH-CFG-001 | MEDIUM | CWE-1104 | Unpinned container base image (`:latest` or no tag) |
| KHOPESH-CFG-002 | MEDIUM | CWE-494 | `ADD` fetches a remote URL without a checksum |
| KHOPESH-CFG-003 | MEDIUM | CWE-284 | Sensitive administrative or database port exposed |
| KHOPESH-CFG-004 | HIGH | CWE-250 | Container runs as root |
| KHOPESH-CFG-005 | CRITICAL | CWE-250 | Privileged container in Docker Compose |
| KHOPESH-CFG-006 | CRITICAL | CWE-250 | Docker daemon socket mounted inside the container |
| KHOPESH-CFG-007 | MEDIUM | CWE-693 | Content-Security-Policy allows `'unsafe-eval'` |
| KHOPESH-CFG-008 | LOW | CWE-942 | Permissive wildcard CORS (`Access-Control-Allow-Origin: *`) |

## CI/CD — GitHub Actions

| Rule | Severity | CWE | Title |
| --- | --- | --- | --- |
| KHOPESH-GHA-001 | CRITICAL | CWE-829 | Untrusted PR code checked out in a privileged `pull_request_target` workflow |
| KHOPESH-GHA-002 | HIGH / MEDIUM | CWE-94 | Script injection via untrusted GitHub context in a `run:` step |
| KHOPESH-GHA-003 | MEDIUM | CWE-829 | Action not pinned to a full-length commit SHA |
| KHOPESH-GHA-004 | HIGH / MEDIUM | CWE-250 | `write-all` permissions, or no explicit `permissions:` block |
| KHOPESH-GHA-005 | HIGH | CWE-77 | Insecure workflow commands re-enabled |
| KHOPESH-GHA-006 | LOW | CWE-200 | Reusable workflow call inherits all secrets |
| KHOPESH-GHA-007 | MEDIUM | CWE-522 | Credentials persisted by `actions/checkout` in a privileged trigger |
| KHOPESH-GHA-008 | HIGH | CWE-284 | Self-hosted runner exposed to fork pull requests |

## PCAP — traffic forensics

| Rule | Severity | CWE | Title |
| --- | --- | --- | --- |
| KHOPESH-NET-001 | HIGH | CWE-200 | TCP SYN port scan pattern |
| KHOPESH-NET-002 | CRITICAL / HIGH | CWE-319 | Cleartext credential (HTTP Basic auth) captured |
| KHOPESH-NET-003 | HIGH | CWE-327 | SMBv1 negotiation detected |

## Network — host and port scanning

| Rule | Severity | CWE | Title |
| --- | --- | --- | --- |
| KHOPESH-SCAN-PORT-&lt;port&gt; | per port | — | Risky service exposed (Telnet, RDP, Redis, MongoDB, Elasticsearch, …) |
| KHOPESH-SCAN-CVE-&lt;port&gt;-&lt;CVE&gt; | from CVSS | — | Service version matches a known CVE |
| KHOPESH-SCAN-BANNER-&lt;port&gt; | LOW | CWE-200 | Service version disclosure |
| KHOPESH-SCAN-TLS-&lt;port&gt; | MEDIUM | CWE-295 | Untrusted, expired or self-signed certificate |
| KHOPESH-SCAN-TLSVER-&lt;port&gt; | HIGH | CWE-327 | Deprecated TLS protocol negotiated |
| KHOPESH-HOST-EDR-001 | CRITICAL | CWE-506 | Suspicious bind-shell listener |
| KHOPESH-HOST-EDR-002 | CRITICAL | CWE-506 | Potential reverse-shell connection |
| KHOPESH-HOST-FW-001 | HIGH | CWE-284 | Host firewall disabled on a profile |

## Web — TLS and HTTP headers

| Rule | Severity | CWE | Title |
| --- | --- | --- | --- |
| KHOPESH-WEB-001 | HIGH | CWE-319 | Plain HTTP without HTTPS |
| KHOPESH-WEB-002 | HIGH | CWE-326 | Deprecated TLS protocol version negotiated |
| KHOPESH-WEB-003 | MEDIUM | CWE-523 | Missing `Strict-Transport-Security` |
| KHOPESH-WEB-004 | MEDIUM | CWE-693 | Missing `Content-Security-Policy` |
| KHOPESH-WEB-005 | LOW | CWE-693 | CSP permits `'unsafe-eval'` |
| KHOPESH-WEB-006 | MEDIUM | CWE-1021 | Missing clickjacking protection |
| KHOPESH-WEB-007 | LOW | CWE-16 | Missing `X-Content-Type-Options: nosniff` |
| KHOPESH-WEB-008 | LOW | CWE-200 | Server version banner disclosure |
| KHOPESH-WEB-009 | MEDIUM | CWE-614 | Cookie missing `Secure` / `HttpOnly` / `SameSite` |

---

## Suppressing a rule

```python
cursor.execute(query)  # khopesh: ignore[KHOPESH-SAST-006]
```

```javascript
element.innerHTML = html; // khopesh: ignore[KHOPESH-SAST-101]
```

Or, for a line above:

```python
# khopesh: ignore-next-line[KHOPESH-SAST-008]
response = requests.get(url, verify=False)
```

Path-level exclusions go in `.khopeshignore` (gitignore-style globs) or
`--exclude GLOB`. Findings that existed before you adopted Khopesh belong in a
`--baseline` JSON report rather than in suppressions.
