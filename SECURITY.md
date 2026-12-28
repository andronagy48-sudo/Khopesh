# Security policy

## Reporting a vulnerability in Khopesh

Please **do not open a public issue** for a security problem in Khopesh itself.
Report it privately through GitHub's
[Security tab → Report a vulnerability](https://github.com/andronagy48-sudo/Khopesh/security/advisories/new)
(private advisory), or by email to **andronagy48@gmail.com**.

Include what you need to make the report reproducible:

- the Khopesh version (`khopesh --version`) and your Python version,
- the smallest input that triggers the problem (a file, a target, the command line),
- what happens, and what you expected to happen instead.

You can expect an acknowledgement within 5 days. If the report is valid we will
agree a disclosure date with you and credit you in the release notes unless you
prefer otherwise.

## What counts as a security issue here

- Code execution, path traversal or SSRF caused by scanning a hostile input
  (a crafted source file, manifest, `Dockerfile`, workflow YAML or `.pcap`).
- A scanner bug that silently hides findings, for example a suppression or
  baseline rule that can be triggered by scanned content.
- Report injection: a finding, file name or snippet that can break out of the
  terminal output or execute script in the HTML report.

A **false positive or a missed detection** is a quality bug, not a security
issue — please use the normal issue tracker for those (they are still very
welcome; precision reports are the most useful kind).

## Scanning other people's systems

Khopesh can scan hosts and networks. Only point it at systems you own or have
written permission to test. Unauthorised scanning is illegal in most
jurisdictions, and `netscan` caps CIDR scans at /16 for that reason.

## Supported versions

The latest minor release receives security fixes. Upgrading is the supported
remediation path: `pip install --upgrade khopesh-sec`.
