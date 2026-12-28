"""Core domain models for Khopesh findings, severities, and scan reports."""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from typing import Any

from khopesh._compat import StrEnum


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }
        return order[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"


class EngineCategory(StrEnum):
    SAST = "SAST"
    SECRETS = "SECRETS"
    SCA = "SCA"
    CONFIG = "CONFIG"
    PCAP = "PCAP"
    NETWORK = "NETWORK"
    WEB = "WEB"
    CICD = "CICD"


#: Score weight per severity. A single CRITICAL in a small project should cost a
#: lot; INFO findings are informational and never move the score.
SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 20,
    Severity.HIGH: 8,
    Severity.MEDIUM: 3,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

#: Project size (files scanned) at which the raw penalty is applied in full.
#: Larger projects divide the penalty by sqrt(files / baseline) so a 2,000-file
#: repository is not graded F just for having more surface area than a script.
SCORE_SIZE_BASELINE = 25

#: A project with a CRITICAL finding never scores above this, one with a HIGH
#: finding never scores above the second value, and one with a MEDIUM finding
#: never reaches grade A (so it cannot score above the third value), however
#: large the project is or however much the size damping divides the penalty.
CRITICAL_SCORE_CAP = 55
HIGH_SCORE_CAP = 80
MEDIUM_SCORE_CAP = 89

#: Policy / hygiene findings (for example "this requirement is not pinned") are
#: reported separately and cost at most this many points in total.
POLICY_PENALTY_PER_FINDING = 0.5
POLICY_PENALTY_CAP = 8.0


@dataclass(slots=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: EngineCategory
    file_path: str
    line: int
    description: str
    remediation: str
    cwe: str = ""
    owasp: str = ""
    cve: str = ""
    cves: list[str] = field(default_factory=list)
    cvss: float | None = None
    snippet: str = ""
    column: int = 1
    confidence: str = "HIGH"
    policy: bool = False
    #: A data-flow finding whose only source is a local file, an environment variable
    #: or a stream. Reported for completeness at LOW confidence, listed separately and
    #: excluded from the posture score: it is configuration, not attacker input.
    weak: bool = False
    kev: bool = False
    kev_date_added: str = ""
    kev_ransomware: str = ""
    epss: float | None = None
    epss_percentile: float | None = None
    #: Ordered data-flow path for taint findings: source -> calls -> sink.
    #: Each entry is ``{"kind", "file", "line", "label"}``.
    dataflow: list[dict[str, object]] = field(default_factory=list)

    def fingerprint(self) -> str:
        return f"{self.rule_id}:{self.file_path}:{self.line}:{self.cve}"

    def baseline_key(self) -> str:
        """Stable identity across line-number shifts for `--baseline` diffing."""
        norm_snippet = " ".join(self.snippet.split())[:160]
        return f"{self.rule_id}|{self.file_path}|{self.cve}|{norm_snippet}"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["category"] = self.category.value
        return data


@dataclass(slots=True)
class ScanReport:
    target_path: str
    scanned_at: str
    duration_seconds: float
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)
    engines_enabled: list[str] = field(default_factory=list)
    host_profiles: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    suppressed_count: int = 0
    baseline_filtered_count: int = 0
    #: Size unit used to damp the penalty. ``None`` uses ``files_scanned``, which
    #: is right for code scans. A network scan sets it to the number of hosts
    #: probed: ``files_scanned`` there is the probe count, and damping by probe
    #: count would divide a real finding into nothing (a /24 at 55 ports is
    #: 13,970 probes). ``0`` disables damping entirely.
    score_size_units: int | None = None

    @property
    def kev_count(self) -> int:
        return sum(1 for f in self.findings if f.kev)

    @property
    def counts_by_severity(self) -> dict[str, int]:
        """Severity counts of the findings a reader acts on (weak-source ones excluded)."""
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            if f.weak:
                continue
            counts[f.severity.value] += 1
        return counts

    @property
    def reported_count(self) -> int:
        """Findings in the main list: everything except weak-source ones."""
        return len(self.findings) - self.weak_count

    @property
    def counts_by_category(self) -> dict[str, int]:
        counts = {c.value: 0 for c in EngineCategory}
        for f in self.findings:
            counts[f.category.value] += 1
        return counts

    @property
    def policy_count(self) -> int:
        return sum(1 for f in self.findings if f.policy)

    @property
    def scored_findings(self) -> list[Finding]:
        """Security findings that count towards the posture score.

        Policy (hygiene) and weak-source findings are excluded: neither is a
        vulnerability a scanner can stand behind on its own.
        """
        return [f for f in self.findings if not f.policy and not f.weak]

    @property
    def weak_count(self) -> int:
        return sum(1 for f in self.findings if f.weak)

    @property
    def security_score(self) -> int:
        """0-100 posture score (100 = cleanest, 0 = highest risk).

        The score is a weighted penalty, damped by project size, with hard caps
        for CRITICAL/HIGH findings and a small capped deduction for policy
        (hygiene) findings so a long list of unpinned requirements cannot bury a
        clean codebase. See docs/scoring.md for the worked examples.
        """
        scored = self.scored_findings
        penalty = float(sum(SEVERITY_WEIGHTS[f.severity] for f in scored))
        units = self.files_scanned if self.score_size_units is None else self.score_size_units
        if penalty > 0 and units > 0:
            size = max(units, SCORE_SIZE_BASELINE)
            penalty *= math.sqrt(SCORE_SIZE_BASELINE / size)
        score = 100.0 - penalty

        if any(f.severity == Severity.CRITICAL for f in scored):
            score = min(score, float(CRITICAL_SCORE_CAP))
        elif any(f.severity == Severity.HIGH for f in scored):
            score = min(score, float(HIGH_SCORE_CAP))
        elif any(f.severity == Severity.MEDIUM for f in scored):
            score = min(score, float(MEDIUM_SCORE_CAP))

        score -= min(POLICY_PENALTY_CAP, POLICY_PENALTY_PER_FINDING * self.policy_count)
        return int(round(max(0.0, min(100.0, score))))

    @property
    def grade(self) -> str:
        score = self.security_score
        if score >= 90:
            return "A"
        if score >= 75:
            return "B"
        if score >= 60:
            return "C"
        if score >= 40:
            return "D"
        return "F"

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner": "Khopesh",
            "target_path": self.target_path,
            "scanned_at": self.scanned_at,
            "duration_seconds": round(self.duration_seconds, 3),
            "files_scanned": self.files_scanned,
            "score_size_units": self.files_scanned if self.score_size_units is None else self.score_size_units,
            "engines_enabled": self.engines_enabled,
            "security_score": self.security_score,
            "grade": self.grade,
            "summary": {
                "total": len(self.findings),
                "security_findings": len(self.scored_findings),
                "policy_findings": self.policy_count,
                "weak_findings": self.weak_count,
                "kev_count": self.kev_count,
                "suppressed_count": self.suppressed_count,
                "baseline_filtered_count": self.baseline_filtered_count,
                "by_severity": self.counts_by_severity,
                "by_category": self.counts_by_category,
            },
            "host_profiles": self.host_profiles,
            "warnings": self.warnings,
            "findings": [f.to_dict() for f in self.findings],
        }
