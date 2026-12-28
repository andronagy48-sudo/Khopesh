"""Real-world benchmark: run Khopesh over public repositories and score the findings.

Unlike the in-house corpus in `benchmark/sast_corpus/`, this harness points the scanner at
code nobody wrote for it. It records what the tool reported, how long it took, and - for
every finding that is not a dependency advisory - the verdict from the manual review in
`benchmark/real_world/review_labels.json`.

Dependency (SCA) findings are scored separately: they are checked against the advisory
ranges in the bundled NVD/OSV database by `benchmark/real_world/verify_sca.py`, because a
human cannot eyeball 380 advisories and the range data is machine-checkable.

Usage:
    python benchmark/run_real_world_benchmark.py \
        --repo psf/requests --repo pallets/flask --repo pallets/jinja --repo OWASP/NodeGoat \
        --workdir /tmp/khopesh-realworld \
        --markdown benchmark/real_world/results.md \
        --json benchmark/real_world/results.json
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

REVIEW_LABELS = Path(__file__).resolve().parent / "real_world" / "review_labels.json"
SCA_PREFIX = "KHOPESH-SCA"


def _run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)


def clone_repo(url: str, workdir: Path) -> Path:
    name = url.rstrip("/").split("/")[-1]
    dest = workdir / name
    if dest.exists():
        _run(["git", "-C", str(dest), "fetch", "--depth", "1", "origin"], cwd=None)
        _run(["git", "-C", str(dest), "reset", "--hard", "origin/HEAD"], cwd=None)
        return dest
    workdir.mkdir(parents=True, exist_ok=True)
    proc = _run(["git", "clone", "--depth", "1", url, str(dest)])
    if proc.returncode != 0:
        raise SystemExit(f"git clone failed for {url}: {proc.stderr.strip()}")
    return dest


def scan(repo_dir: Path, report_path: Path) -> tuple[dict, float]:
    started = time.perf_counter()
    proc = _run(
        [
            sys.executable,
            "-m",
            "khopesh",
            "scan",
            str(repo_dir),
            "--offline",
            "--no-color",
            "--json",
            str(report_path),
        ]
    )
    wall = time.perf_counter() - started
    if proc.returncode not in (0, 1):
        raise SystemExit(f"scan failed for {repo_dir}: {proc.stderr.strip()}")
    return json.loads(report_path.read_text()), wall


def load_labels() -> dict:
    if not REVIEW_LABELS.is_file():
        return {"repos": {}}
    return json.loads(REVIEW_LABELS.read_text())


def label_for(labels: dict, slug: str, finding: dict) -> dict | None:
    repo_labels = labels.get("repos", {}).get(slug, {})
    for entry in repo_labels.get("findings", []):
        if (
            entry["rule"] == finding["rule_id"]
            and entry["file"] == finding["file_path"]
            and entry["line"] == finding["line"]
        ):
            return entry
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Khopesh against public repositories and score the findings.")
    parser.add_argument("--repo", action="append", required=True, help="owner/name on GitHub (repeatable)")
    parser.add_argument("--workdir", default="/tmp/khopesh-realworld", help="Where to clone the repositories")
    parser.add_argument("--markdown", default=None, help="Write the Markdown report here")
    parser.add_argument("--json", dest="json_out", default=None, help="Write the JSON results here")
    parser.add_argument("--keep", action="store_true", help="Keep the cloned repositories")
    args = parser.parse_args()

    workdir = Path(args.workdir)
    labels = load_labels()
    results = []
    tool_version = _run([sys.executable, "-m", "khopesh", "--version"]).stdout.strip() or "khopesh"

    for slug in args.repo:
        url = f"https://github.com/{slug}.git"
        repo_dir = clone_repo(url, workdir)
        commit = _run(["git", "-C", str(repo_dir), "rev-parse", "HEAD"]).stdout.strip()
        report, wall = scan(repo_dir, workdir / f"{repo_dir.name}.json")

        findings = report["findings"]
        sca = [f for f in findings if f["rule_id"].startswith(SCA_PREFIX)]
        code_findings = [f for f in findings if not f["rule_id"].startswith(SCA_PREFIX)]
        # Weak-source findings (a local file, an environment variable or a stream) are
        # reported at LOW confidence and kept out of the headline count, exactly as the
        # scanner keeps them out of its score.
        weak = [
            {"rule": f["rule_id"], "file": f"{f['file_path']}:{f['line']}", "title": f["title"]}
            for f in code_findings
            if f.get("weak")
        ]
        other = [f for f in code_findings if not f.get("weak")]

        reviewed, unreviewed = [], []
        for f in other:
            entry = label_for(labels, slug, f)
            if entry is None:
                unreviewed.append({"rule": f["rule_id"], "file": f"{f['file_path']}:{f['line']}", "title": f["title"]})
            else:
                reviewed.append(entry)

        sca_review = labels.get("repos", {}).get(slug, {}).get("sca", {})
        results.append(
            {
                "repo": slug,
                "url": f"https://github.com/{slug}",
                "commit": commit,
                "tool_version": tool_version,
                "files_scanned": report["files_scanned"],
                "runtime_seconds": round(report["duration_seconds"], 3),
                "wall_seconds": round(wall, 3),
                "findings": len(findings),
                "by_severity": report["summary"]["by_severity"],
                "policy_findings": report["summary"]["policy_findings"],
                "sca": {
                    "findings": len(sca),
                    "advisories": sum(len(f.get("cves") or []) for f in sca),
                    **sca_review,
                },
                "code_rules": {
                    "findings": len(other),
                    "weak_findings": len(weak),
                    "weak": weak,
                    "tp": sum(1 for e in reviewed if e["verdict"] == "tp"),
                    "fp": sum(1 for e in reviewed if e["verdict"] == "fp"),
                    "unreviewed": unreviewed,
                    "labels": reviewed,
                },
            }
        )

    payload = {"tool_version": tool_version, "offline": True, "repos": results}
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(payload, indent=2) + "\n")

    if args.markdown:
        Path(args.markdown).write_text(render_markdown(results) + "\n")

    if not args.keep:
        shutil.rmtree(workdir, ignore_errors=True)
    return 0


def render_markdown(results: list[dict]) -> str:
    lines = [
        "# Real-world benchmark results",
        "",
        "Generated by `python benchmark/run_real_world_benchmark.py`. Every number below comes from a scan of the",
        "commit named in the table, run with `--offline` so the bundled advisory database is the only input.",
        "",
        "| Repository | Commit | Files | Findings | Critical | High | Medium | Low | Scan time |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in results:
        sev = r["by_severity"]
        lines.append(
            f"| [{r['repo']}]({r['url']}) | `{r['commit'][:10]}` | {r['files_scanned']} | {r['findings']} | "
            f"{sev['CRITICAL']} | {sev['HIGH']} | {sev['MEDIUM']} | {sev['LOW']} | {r['runtime_seconds']:.2f}s |"
        )

    lines += [
        "",
        "## Dependency advisories (SCA)",
        "",
        "| Repository | Findings | Advisories matched | True positive | False positive | Missed |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in results:
        s = r["sca"]
        lines.append(
            f"| {r['repo']} | {s['findings']} | {s['advisories']} | {s.get('tp', '-')} | {s.get('fp', '-')} | {s.get('fn', '-')} |"
        )

    lines += [
        "",
        "## Code, CI and config rules (manual review)",
        "",
        "| Repository | Findings (MEDIUM+) | True positive | False positive | Precision | Weak-source (LOW, not scored) |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in results:
        c = r["code_rules"]
        judged = c["tp"] + c["fp"]
        precision = f"{100 * c['tp'] / judged:.0f}%" if judged else "n/a"
        lines.append(f"| {r['repo']} | {c['findings']} | {c['tp']} | {c['fp']} | {precision} | {c.get('weak_findings', 0)} |")

    lines += ["", "### Per-finding verdicts", ""]
    for r in results:
        if not r["code_rules"]["labels"]:
            continue
        lines += [f"#### {r['repo']}", "", "| Verdict | Rule | Location | Why |", "| --- | --- | --- | --- |"]
        for entry in r["code_rules"]["labels"]:
            verdict = "true positive" if entry["verdict"] == "tp" else "false positive"
            lines.append(f"| {verdict} | `{entry['rule']}` | `{entry['file']}:{entry['line']}` | {entry['note']} |")
        lines.append("")

    weak_rows = [(r["repo"], w) for r in results for w in r["code_rules"].get("weak", [])]
    if weak_rows:
        lines += [
            "### Weak-source findings (LOW confidence, not counted above)",
            "",
            "Each of these paths starts at a local file, an environment variable or a stream: configuration",
            "the operator controls, which is why they are reported separately and excluded from the score.",
            "Run the scanner with `--no-weak-sources` to hide them.",
            "",
            "| Repository | Rule | Location | Title |",
            "| --- | --- | --- | --- |",
        ]
        for repo, w in weak_rows:
            lines.append(f"| {repo} | `{w['rule']}` | `{w['file']}` | {w['title']} |")
        lines.append("")

    unreviewed = [(r["repo"], u) for r in results for u in r["code_rules"]["unreviewed"]]
    if unreviewed:
        lines += ["### Unreviewed findings", ""]
        for repo, u in unreviewed:
            lines.append(f"- {repo}: `{u['rule']}` at `{u['file']}` - {u['title']}")
        lines.append("")

    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
