"""Multi-engine scan orchestrator for Khopesh."""

from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from khopesh._compat import UTC, datetime
from khopesh.engines.config_engine import scan_file_config
from khopesh.engines.js_taint import JS_EXTENSIONS, tree_sitter_available, unavailable_message
from khopesh.engines.pcap_engine import scan_pcap_file
from khopesh.engines.sast_engine import scan_file_sast
from khopesh.engines.sca_engine import DependencyRef, parse_dependencies, scan_dependencies_sca
from khopesh.engines.secrets_engine import scan_file_secrets
from khopesh.engines.taint import MAX_INDEXED_MODULES, ProjectIndex
from khopesh.engines.workflow_engine import scan_file_workflow
from khopesh.models import EngineCategory, Finding, ScanReport
from khopesh.suppression import (
    apply_baseline,
    filter_inline_suppressions,
    is_path_ignored,
    load_ignore_patterns,
)
from khopesh.threat_intel import enrich_findings_with_threat_intel, finding_priority_key

DEFAULT_IGNORED_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "node_modules", ".venv", "venv", "env", "dist", "build", ".next", ".vercel",
}

#: Test, example, documentation and vendored directories are skipped by default:
#: they are not shipped, and their intentionally-broken fixtures drown real
#: findings (a typical pytest suite full of `verify=False` and `pickle.loads`
#: round-trips once made a clean library score 0/100). Pass ``include_tests=True``
#: (CLI: ``--include-tests``) to scan them anyway.
NON_PRODUCTION_DIRS = {
    "test", "tests", "testing", "__tests__", "spec", "specs",
    "example", "examples", "sample", "samples", "demo", "demos",
    "doc", "docs", "documentation",
    "vendor", "vendored", "third_party", "third-party", "external",
    "fixtures", "fixture", "testdata", "test_data", "test-data",
    "benchmark", "benchmarks",
}

MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024       # 2 MB cap for source/config files
MAX_PCAP_SIZE_BYTES = 25 * 1024 * 1024      # 25 MB cap for binary packet captures
PCAP_EXTENSIONS = {".pcap", ".cap"}


def collect_target_files(
    root: Path,
    extra_ignores: set[str] | None = None,
    ignore_patterns: list[str] | None = None,
    include_tests: bool = False,
    skipped_dirs_out: list[str] | None = None,
) -> list[Path]:
    if root.is_file():
        return [root]

    ignored = DEFAULT_IGNORED_DIRS | (extra_ignores or set())
    if not include_tests:
        ignored = ignored | NON_PRODUCTION_DIRS
    patterns = ignore_patterns if ignore_patterns is not None else load_ignore_patterns(root)
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        kept_dirs: list[str] = []
        for d in dirnames:
            rel_dir = (Path(dirpath) / d).relative_to(root).as_posix()
            if d in ignored or is_path_ignored(rel_dir + "/", patterns):
                if d in NON_PRODUCTION_DIRS and skipped_dirs_out is not None:
                    skipped_dirs_out.append(rel_dir)
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fn in filenames:
            fp = Path(dirpath) / fn
            try:
                if not fp.is_file():
                    continue
                rel = fp.relative_to(root).as_posix()
                if is_path_ignored(rel, patterns):
                    continue
                cap = MAX_PCAP_SIZE_BYTES if fp.suffix.lower() in PCAP_EXTENSIONS else MAX_FILE_SIZE_BYTES
                if fp.stat().st_size <= cap:
                    files.append(fp)
            except OSError:
                continue
    return sorted(files)


def collect_project_dependencies(
    target: Path,
    exclude_patterns: list[str] | None = None,
    include_tests: bool = False,
) -> list[DependencyRef]:
    """Collect all parsed Python/npm dependencies from manifests and lockfiles under `target`."""
    resolved = target.resolve()
    base_dir = resolved if resolved.is_dir() else resolved.parent
    patterns = load_ignore_patterns(resolved, extra_patterns=exclude_patterns)
    files = collect_target_files(resolved, ignore_patterns=patterns, include_tests=include_tests)
    deps: list[DependencyRef] = []
    for fp in files:
        rel = fp.relative_to(base_dir).as_posix() if fp != resolved or resolved.is_dir() else fp.name
        deps.extend(parse_dependencies(fp, rel))
    return deps


def run_scan(
    target: Path,
    enabled_engines: set[EngineCategory] | None = None,
    offline: bool = False,
    max_workers: int = 8,
    exclude_patterns: list[str] | None = None,
    baseline_path: Path | None = None,
    sbom_deps_out: list[DependencyRef] | None = None,
    include_tests: bool = False,
    include_weak_sources: bool = True,
) -> ScanReport:
    start = time.perf_counter()
    target = target.resolve()
    base_dir = target if target.is_dir() else target.parent
    engines = enabled_engines or {
        EngineCategory.SAST,
        EngineCategory.SECRETS,
        EngineCategory.SCA,
        EngineCategory.CONFIG,
        EngineCategory.PCAP,
        EngineCategory.CICD,
    }

    ignore_patterns = load_ignore_patterns(target, extra_patterns=exclude_patterns)
    skipped_dirs: list[str] = []
    files = collect_target_files(
        target,
        ignore_patterns=ignore_patterns,
        include_tests=include_tests,
        skipped_dirs_out=skipped_dirs,
    )
    all_findings: list[Finding] = []
    all_deps: list[DependencyRef] = []

    # SAST is inter-procedural: one index over every Python module in the scan lets
    # the taint engine follow data across files and resolve a function's callers.
    # Above MAX_INDEXED_MODULES the index is skipped and each file is analysed alone,
    # which only costs precision on cross-file paths.
    sast_project: ProjectIndex | None = None
    if EngineCategory.SAST in engines:
        py_sources: list[tuple[str, Path, str]] = []
        for fp in files:
            if fp.suffix.lower() != ".py":
                continue
            rel = fp.relative_to(base_dir).as_posix() if fp != target or target.is_dir() else fp.name
            try:
                py_sources.append((rel, fp, fp.read_text(encoding="utf-8", errors="ignore")))
            except OSError:
                continue
        if 0 < len(py_sources) <= MAX_INDEXED_MODULES:
            sast_project = ProjectIndex.from_sources(py_sources, include_weak=include_weak_sources)
            sast_project.analyse()

    def _process_file(fp: Path) -> tuple[list[Finding], list[DependencyRef]]:
        rel = fp.relative_to(base_dir).as_posix() if fp != target or target.is_dir() else fp.name
        local_findings: list[Finding] = []
        local_deps: list[DependencyRef] = []

        if fp.suffix.lower() in PCAP_EXTENSIONS:
            if EngineCategory.PCAP in engines:
                local_findings.extend(scan_pcap_file(fp, rel))
            return local_findings, local_deps

        if EngineCategory.SAST in engines:
            local_findings.extend(scan_file_sast(fp, rel, project=sast_project, include_weak=include_weak_sources))
        if EngineCategory.SECRETS in engines:
            local_findings.extend(scan_file_secrets(fp, rel))
        if EngineCategory.CONFIG in engines:
            local_findings.extend(scan_file_config(fp, rel))
        if EngineCategory.CICD in engines:
            local_findings.extend(scan_file_workflow(fp, rel))
        if EngineCategory.SCA in engines or sbom_deps_out is not None:
            local_deps.extend(parse_dependencies(fp, rel))

        return local_findings, local_deps

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        for file_findings, file_deps in pool.map(_process_file, files):
            all_findings.extend(file_findings)
            all_deps.extend(file_deps)

    if sbom_deps_out is not None:
        sbom_deps_out.extend(all_deps)

    scan_warnings: list[str] = []
    if EngineCategory.SAST in engines and not tree_sitter_available():
        if any(fp.suffix.lower() in JS_EXTENSIONS for fp in files):
            scan_warnings.append(unavailable_message())
    if skipped_dirs:
        sample = ", ".join(sorted(skipped_dirs)[:6])
        more = f" and {len(skipped_dirs) - 6} more" if len(skipped_dirs) > 6 else ""
        scan_warnings.append(
            f"Skipped {len(skipped_dirs)} test/example/docs directory(ies) by default ({sample}{more}). "
            f"Pass --include-tests to scan them."
        )
    if EngineCategory.SCA in engines and all_deps:
        all_findings.extend(scan_dependencies_sca(all_deps, offline=offline, warnings_out=scan_warnings))

    # Deduplicate findings before suppression / baseline filtering
    deduped: dict[str, Finding] = {}
    for f in all_findings:
        deduped.setdefault(f.fingerprint(), f)

    findings_list, suppressed_count = filter_inline_suppressions(list(deduped.values()), base_dir)

    baseline_filtered = 0
    if baseline_path is not None:
        findings_list, baseline_filtered = apply_baseline(findings_list, baseline_path)

    enrich_findings_with_threat_intel(findings_list, offline=offline, warnings_out=scan_warnings)
    sorted_findings = sorted(findings_list, key=finding_priority_key)

    elapsed = time.perf_counter() - start
    return ScanReport(
        target_path=str(target),
        scanned_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        duration_seconds=elapsed,
        files_scanned=len(files),
        findings=sorted_findings,
        engines_enabled=sorted(e.value for e in engines),
        warnings=scan_warnings,
        suppressed_count=suppressed_count,
        baseline_filtered_count=baseline_filtered,
    )
