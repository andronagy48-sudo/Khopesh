"""Tests for CPE vendor/platform scoping and distribution-banner handling.

A real Ubuntu 22.04 scan reported CVE-2008-3844 on OpenSSH 8.9p1: an advisory that
only applies to the OpenSSH shipped in RHEL 4/5, matched because the CPE query names
the product and ignores the operating system. These tests pin the filter and the
confidence downgrade for a distribution-patched banner.
"""

from __future__ import annotations

import pytest

from khopesh.cve_intel import (
    AffectedRange,
    ServiceAdvisory,
    cpe_applies_to,
    distro_revision,
    platform_from_banner,
)
from khopesh.engines import netscan_engine
from khopesh.engines.netscan_engine import OpenPortObservation, evaluate_open_port
from khopesh.models import Severity

UBUNTU_BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.15"
RHEL_CPES = (
    "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*",
    "cpe:2.3:o:redhat:enterprise_linux:5.0:*:*:*:*:*:*:*",
)
UBUNTU_CPES = (
    "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*",
    "cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*",
)


def _advisory(cve: str, cpes: tuple[str, ...], platforms: tuple[str, ...]) -> ServiceAdvisory:
    return ServiceAdvisory(
        product="openssh",
        cve=cve,
        cvss=9.3,
        severity=Severity.CRITICAL,
        title=f"openssh 8.9p1 affected by {cve}",
        remediation="upgrade",
        ranges=(AffectedRange(introduced="0", fixed="9.9"),),
        cpes=cpes,
        platforms=platforms,
    )


def test_platform_and_revision_are_read_from_the_banner() -> None:
    assert platform_from_banner(UBUNTU_BANNER) == "ubuntu"
    assert platform_from_banner("SSH-2.0-OpenSSH_9.6p1 Debian-3+deb12u2") == "debian"
    assert platform_from_banner("SSH-2.0-OpenSSH_8.7") == ""
    assert distro_revision(UBUNTU_BANNER) == "3ubuntu0.15"
    assert distro_revision("OpenSSH_9.6p1 Debian-3+deb12u2") == "3+deb12u2"
    assert distro_revision("OpenSSH_8.7") == ""


def test_rhel_scoped_advisory_is_rejected_on_ubuntu() -> None:
    assert cpe_applies_to(RHEL_CPES, ("rhel",), "openbsd", "openssh", "ubuntu") is False


def test_ubuntu_scoped_advisory_is_accepted_on_ubuntu() -> None:
    assert cpe_applies_to(UBUNTU_CPES, ("ubuntu",), "openbsd", "openssh", "ubuntu") is True


def test_debian_scoped_advisory_is_kept_for_an_ubuntu_target() -> None:
    debian_cpes = ("cpe:2.3:o:debian:debian_linux:12.0:*:*:*:*:*:*:*",)
    assert cpe_applies_to(debian_cpes, ("debian",), "openbsd", "openssh", "ubuntu") is True
    suse_cpes = ("cpe:2.3:o:suse:suse_linux:15:*:*:*:*:*:*:*",)
    assert cpe_applies_to(suse_cpes, ("suse",), "openbsd", "openssh", "ubuntu") is False


def test_unknown_platform_and_missing_cpe_data_stay_permissive() -> None:
    assert cpe_applies_to(RHEL_CPES, ("rhel",), "openbsd", "openssh", "") is True
    assert cpe_applies_to((), (), "openbsd", "openssh", "ubuntu") is True


def test_advisory_for_another_product_is_rejected() -> None:
    cpes = ("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",)
    assert cpe_applies_to(cpes, (), "openbsd", "openssh", "ubuntu") is False


def test_rhel_only_cve_produces_no_finding_on_an_ubuntu_banner(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(netscan_engine, "match_offline_service_cves", lambda product, version: [])
    monkeypatch.setattr(
        netscan_engine,
        "query_nvd_cpe_live",
        lambda product, version, warnings_out=None, platform="": [
            _advisory("CVE-2008-3844", RHEL_CPES, ("rhel",)),
            _advisory("CVE-2024-6387", UBUNTU_CPES, ("ubuntu",)),
        ],
    )
    obs = OpenPortObservation(host="10.0.0.5", port=22, banner=UBUNTU_BANNER)
    findings = evaluate_open_port(obs, offline=False, warnings_out=[])
    assert [f.cve for f in findings if f.cve] == ["CVE-2024-6387"]


def test_distribution_revision_lowers_confidence_and_explains_why(monkeypatch: pytest.MonkeyPatch) -> None:
    advisory = _advisory("CVE-2024-6387", (), ())
    monkeypatch.setattr(netscan_engine, "match_offline_service_cves", lambda product, version: [advisory])
    obs = OpenPortObservation(host="10.0.0.5", port=22, banner=UBUNTU_BANNER)
    results = [f for f in evaluate_open_port(obs, offline=True, warnings_out=[]) if f.cve]
    assert len(results) == 1
    assert results[0].confidence == "MEDIUM"
    assert "3ubuntu0.15" in results[0].description
    assert "backport" in results[0].description


def test_assume_vendor_patched_suppresses_the_cve_and_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    advisory = _advisory("CVE-2024-6387", (), ())
    monkeypatch.setattr(netscan_engine, "match_offline_service_cves", lambda product, version: [advisory])
    warnings: list[str] = []
    obs = OpenPortObservation(host="10.0.0.5", port=22, banner=UBUNTU_BANNER)
    findings = evaluate_open_port(obs, offline=True, warnings_out=warnings, assume_vendor_patched=True)
    assert [f for f in findings if f.cve] == []
    assert any("--assume-vendor-patched" in w for w in warnings)


def test_a_plain_banner_keeps_high_confidence(monkeypatch: pytest.MonkeyPatch) -> None:
    advisory = _advisory("CVE-2024-6387", (), ())
    monkeypatch.setattr(netscan_engine, "match_offline_service_cves", lambda product, version: [advisory])
    obs = OpenPortObservation(host="10.0.0.5", port=22, banner="SSH-2.0-OpenSSH_8.9p1")
    findings = [f for f in evaluate_open_port(obs, offline=True, warnings_out=[]) if f.cve]
    assert len(findings) == 1
    assert findings[0].confidence == "HIGH"
