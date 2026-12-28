"""Independent check of Khopesh's dependency (SCA) findings on a real repository.

Khopesh reports one finding per vulnerable package, listing every advisory that applies to
the pinned version. A human cannot review hundreds of advisories by hand, but the claim is
machine-checkable: re-read the manifests, look the advisory up in the bundled NVD/OSV
database, and compare version ranges with an implementation that does not share code with
the scanner's matcher.

    python benchmark/real_world/verify_sca.py --repo /tmp/flask --report /tmp/flask.json

Output (JSON): per dependency, the advisories that should apply and the ones the report
claimed, plus the totals: true positives, false positives and missed advisories.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from khopesh.engines.sca_engine import OFFLINE_ADVISORIES, load_cve_database

NUM_RE = re.compile(r"\d+")
PRERELEASE_RANK = {"dev": -4, "alpha": -3, "beta": -2, "pre": -1, "rc": -1}


def version_key(raw: str) -> tuple[int, ...] | None:
    """`1.2.3rc1` -> `(1, 2, 3, 0, -1, 1)`; unknown formats fall back to their digit runs."""
    text = raw.strip().lstrip("vV=~^<>!")
    if not text:
        return None
    m = re.match(r"^(\d+(?:\.\d+)*)(.*)$", text)
    if not m:
        return None
    parts = [int(p) for p in m.group(1).split(".")[:4]]
    while len(parts) < 4:
        parts.append(0)
    pre, sub = 0, 0
    rest = m.group(2).strip().lower()
    if rest:
        pm = re.match(r"^[_.-]?(alpha|beta|rc|pre|dev)\.?(\d*)", rest)
        if pm:
            pre = PRERELEASE_RANK.get(pm.group(1), -1)
            sub = int(pm.group(2) or 0)
        else:
            sm = re.match(r"^[_.-]?p(\d+)", rest)
            if sm:
                sub = int(sm.group(1))
            else:
                lm = re.match(r"^([a-z])", rest)
                if lm:
                    sub = ord(lm.group(1)) - ord("a") + 1
    return (parts[0], parts[1], parts[2], parts[3], pre, sub)


def lower_than(a: str, b: str) -> bool:
    ka, kb = version_key(a), version_key(b)
    if ka is None or kb is None:
        return False
    return ka < kb


def in_curated_range(version: str, introduced: str | None, fixed: str) -> bool:
    if not lower_than(version, fixed):
        return False
    return introduced is None or not lower_than(version, introduced)


def in_db_range(version: str, rng: Any) -> bool:
    """OSV-style range test with this file's own comparison, not the scanner's matcher."""
    introduced, fixed = rng.introduced, rng.fixed
    last_affected = rng.last_affected
    if introduced is None and fixed is None and last_affected is None:
        return False
    if introduced is not None:
        if lower_than(version, introduced):
            return False
        if getattr(rng, "introduced_exclusive", False) and version_key(version) == version_key(introduced):
            return False
    if fixed is not None and not lower_than(version, fixed):
        return False
    if last_affected is not None and lower_than(last_affected, version):
        return False
    return True


def db_advisories(ecosystem: str, name: str, version: str) -> set[str]:
    """Every advisory in the bundled database whose ranges cover `version`."""
    _, packages = load_cve_database()
    hits: set[str] = set()
    for adv in packages.get((ecosystem, name.lower()), []):
        listed = version in adv.versions
        if listed or any(in_db_range(version, rng) for rng in adv.ranges):
            hits.add(adv.cve)
    return hits


def curated_advisories(ecosystem: str, name: str, version: str, already: set[str]) -> set[str]:
    hits: set[str] = set()
    for introduced, fixed, cve, _cvss, _summary in OFFLINE_ADVISORIES.get((ecosystem, name.lower()), []):
        if cve in already:
            continue
        if in_curated_range(version, introduced, fixed):
            hits.add(cve)
    return hits


def expected_advisories(ecosystem: str, name: str, version: str) -> set[str]:
    hits = db_advisories(ecosystem, name, version)
    return hits | curated_advisories(ecosystem, name, version, hits)


def manifest_dependencies(repo: Path) -> list[tuple[str, str, str, str]]:
    """(ecosystem, package, version, manifest) for the manifests Khopesh reads."""
    deps: list[tuple[str, str, str, str]] = []
    try:
        import tomllib  # type: ignore[import-not-found]
    except ModuleNotFoundError:  # Python 3.10
        import tomli as tomllib  # type: ignore[no-redef]

    for lock in repo.rglob("uv.lock"):
        data = tomllib.loads(lock.read_text(encoding="utf-8"))
        for pkg in data.get("package", []):
            if pkg.get("name") and pkg.get("version"):
                deps.append(("PyPI", pkg["name"], pkg["version"], str(lock.relative_to(repo))))
    for lock in repo.rglob("package-lock.json"):
        data = json.loads(lock.read_text(encoding="utf-8"))
        packages = data.get("packages") or {}
        if packages:
            for key, meta in packages.items():
                if not key or not isinstance(meta, dict) or not meta.get("version"):
                    continue
                name = meta.get("name") or key.split("node_modules/")[-1]
                deps.append(("npm", str(name), meta["version"], str(lock.relative_to(repo))))
        else:
            for name, meta in (data.get("dependencies") or {}).items():
                if isinstance(meta, dict) and meta.get("version"):
                    deps.append(("npm", name, meta["version"], str(lock.relative_to(repo))))
    for manifest in repo.rglob("package.json"):
        data = json.loads(manifest.read_text(encoding="utf-8"))
        for section in ("dependencies", "devDependencies"):
            for name, spec in (data.get(section) or {}).items():
                if not isinstance(spec, str):
                    continue
                m = re.match(r"^(?:[\^~]|>=|<=|=)?\s*(\d+\.\d+\.\d+(?:-[A-Za-z0-9.\-]+)?)", spec.strip())
                if m:
                    deps.append(("npm", name, m.group(1), str(manifest.relative_to(repo))))
    for req in list(repo.glob("requirements*.txt")) + list(repo.glob("*/requirements*.txt")):
        for line in req.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = re.match(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(==|>=)\s*([0-9][A-Za-z0-9_.\-]*)", line)
            if m:
                version = m.group(3) if m.group(2) == "==" else f">={m.group(3)}"
                deps.append(("PyPI", m.group(1), version, str(req.relative_to(repo))))
    for pyproject in repo.rglob("pyproject.toml"):
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        for entry in data.get("project", {}).get("dependencies", []) or []:
            if not isinstance(entry, str):
                continue
            m = re.match(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(==|>=)\s*([0-9][A-Za-z0-9_.\-]*)", entry)
            if m:
                version = m.group(3) if m.group(2) == "==" else f">={m.group(3)}"
                deps.append(("PyPI", m.group(1), version, str(pyproject.relative_to(repo))))
    return deps


def claimed_advisories(report: dict[str, Any]) -> dict[tuple[str, str, str], set[str]]:
    claimed: dict[tuple[str, str, str], set[str]] = {}
    for finding in report.get("findings", []):
        if not finding["rule_id"].startswith("KHOPESH-SCA"):
            continue
        snippet = finding.get("snippet") or ""
        pinned = re.match(r"([A-Za-z0-9_.\-]+)\s*\(([^)]+)\)", snippet)
        floor = re.match(r"([A-Za-z0-9_.\-]+)>=([0-9][^\s]*)", snippet)
        if pinned:
            key = (finding["file_path"], pinned.group(1).lower(), pinned.group(2))
        elif floor:
            key = (finding["file_path"], floor.group(1).lower(), ">=" + floor.group(2))
        else:
            continue
        claimed.setdefault(key, set()).update(cve for cve in (finding.get("cves") or []) if cve)
    return claimed


def verify(repo: Path, report: dict[str, Any]) -> dict[str, Any]:
    claimed = claimed_advisories(report)
    # A lockfile can list the same package and version at several paths; count each
    # (manifest, package, version, advisory) once so the totals line up with the report,
    # which already groups per package and version.
    expected_by_dep: dict[tuple[str, str, str], set[str]] = {}
    for ecosystem, name, version, manifest in manifest_dependencies(repo):
        key = (manifest, name.lower(), version)
        base = version[2:] if version.startswith(">=") else version
        expected_by_dep.setdefault(key, set()).update(expected_advisories(ecosystem, name, base))

    tp = fp = fn = 0
    details = []
    for (manifest, name, version), expected in expected_by_dep.items():
        got = claimed.get((manifest, name, version), set())
        extra = sorted(got - expected)
        missed = sorted(expected - got)
        tp += len(expected & got)
        fp += len(extra)
        fn += len(missed)
        if extra or missed:
            details.append({"package": f"{name} {version}", "manifest": manifest, "false_positive": extra, "missed": missed})
    return {"tp": tp, "fp": fp, "fn": fn, "details": details}


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Khopesh dependency findings against the bundled advisory database.")
    parser.add_argument("--repo", required=True, help="Path to the checked-out repository")
    parser.add_argument("--report", required=True, help="Khopesh JSON report for that repository")
    args = parser.parse_args()
    result = verify(Path(args.repo), json.loads(Path(args.report).read_text(encoding="utf-8")))
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
