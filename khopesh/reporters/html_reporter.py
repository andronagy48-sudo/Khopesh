"""Interactive self-contained HTML Executive & Engineer Security Dashboard."""

from __future__ import annotations

import html
import json
from typing import Any

from khopesh import __version__
from khopesh.models import ScanReport


def safe_json_for_html_script(value: Any) -> str:
    """Serialize JSON safely for inline `<script>` embedding.

    Escapes `<`, `>`, `&`, and Unicode line terminators (`U+2028`, `U+2029`) as `\\uXXXX`
    sequences so untrusted code snippets containing `</script>` or `<!--` can never break
    out of the `<script>` element during HTML tokenization.
    """
    raw = json.dumps(value)
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def to_html_dashboard(report: ScanReport) -> str:
    counts = report.counts_by_severity
    cats = report.counts_by_category
    score = report.security_score
    grade = report.grade
    score_color = "#22c55e" if score >= 80 else "#f59e0b" if score >= 55 else "#ef4444"
    findings_json = safe_json_for_html_script([f.to_dict() for f in report.findings])
    unit_word = "ports probed" if report.host_profiles else "files"

    warnings_html = ""
    if report.warnings:
        items = "".join(f"<li>{html.escape(w)}</li>" for w in report.warnings)
        warnings_html = (
            '<section class="card" style="border-color:rgba(234,179,8,0.45);background:rgba(234,179,8,0.08);">'
            '<div style="font-size:12px;font-weight:800;color:#facc15;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px;">Scan Warnings</div>'
            f'<ul style="padding-left:18px;font-size:13px;color:#fef08a;">{items}</ul>'
            "</section>"
        )

    hosts_html = ""
    if report.host_profiles:
        cards = []
        for hp in report.host_profiles:
            badge_col = "#22c55e" if hp["alive"] else "#eab308"
            note_html = ""
            if not hp["alive"]:
                note_html = (
                    '<div style="margin-top:10px;font-size:12.5px;color:#fde047;">'
                    "Target did not respond to ICMP Ping, LAN ARP, or TCP probes &mdash; verify the IP is online or scan your /24 subnet."
                    "</div>"
                )
            elif hp["open_count"] == 0:
                note_html = (
                    f'<div style="margin-top:10px;font-size:12.5px;color:#86efac;">'
                    f'Device is ONLINE on your network with 0 exposed services across {int(hp["ports_probed"])} probed ports (firewalled/hardened client). '
                    f"Run with <code>--ports 1-1024</code> to sweep additional ports."
                    f"</div>"
                )
            ip_lbl = f"{hp['ip']} ({hp['resolved_ip']})" if hp.get("resolved_ip") and hp["resolved_ip"] != hp["ip"] else str(hp["ip"])
            svc_rows = ""
            if hp.get("open_services"):
                items_li = "".join(
                    f"<li><code>{int(s['port'])}/tcp</code> <strong>{html.escape(str(s['service']))}</strong>: "
                    f"{html.escape(str(s.get('version_display') or s.get('version') or ''))}"
                    + (f" <span style='color:var(--muted);'>({html.escape(str(s['stack']))})</span>" if s.get("stack") else "")
                    + "</li>"
                    for s in hp["open_services"]
                )
                svc_rows = f'<ul style="margin-top:8px;padding-left:18px;font-size:13px;">{items_li}</ul>'

            cards.append(
                f"""<div class="card" style="display:flex;flex-direction:column;gap:8px;">
                  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
                    <div style="font-size:17px;font-weight:800;font-family:Consolas,monospace;">Host: {html.escape(ip_lbl)}</div>
                    <span class="tag" style="color:{badge_col};border-color:{badge_col};font-weight:700;">{html.escape(str(hp['status']))}</span>
                  </div>
                  <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px;font-size:13px;margin-top:4px;">
                    <div><span style="color:var(--muted);">Hostname / PTR:</span> <code>{html.escape(str(hp['hostname']))}</code></div>
                    <div><span style="color:var(--muted);">Hosting / Cloud / ASN:</span> <code>{html.escape(str(hp.get('hosting', 'N/A')))}</code></div>
                    <div><span style="color:var(--muted);">MAC Address:</span> <code>{html.escape(str(hp['mac']))}</code></div>
                    <div><span style="color:var(--muted);">Hardware / Wi-Fi Vendor:</span> {html.escape(str(hp['vendor']))}</div>
                    <div><span style="color:var(--muted);">OS / Platform:</span> {html.escape(str(hp['os_guess']))}</div>
                    <div><span style="color:var(--muted);">Ping Latency:</span> <code>{html.escape(str(hp['rtt_ms']))}</code></div>
                    <div><span style="color:var(--muted);">Port States ({int(hp['ports_probed'])} probed):</span> <strong>{int(hp['open_count'])}</strong> Open &middot; <strong>{int(hp['closed_count'])}</strong> Closed (RST) &middot; <strong>{int(hp['filtered_count'])}</strong> Filtered</div>
                  </div>
                  {svc_rows}
                  {note_html}
                </div>"""
            )
        hosts_html = '<section style="display:flex;flex-direction:column;gap:12px;">' + "".join(cards) + "</section>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';" />
  <title>Khopesh Security Report &mdash; {html.escape(report.target_path)}</title>
  <style>
    :root {{
      --bg: #070b14; --card: #101726; --soft: #0c1220; --border: #1f2b45;
      --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8;
      --crit: #ef4444; --high: #f97316; --med: #eab308; --low: #38bdf8;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ background: var(--bg); color: var(--text); font-family: system-ui, -apple-system, Segoe UI, sans-serif; padding: 24px; line-height: 1.55; }}
    .wrap {{ max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 18px; }}
    .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 16px; padding: 20px; }}
    .top {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 18px; }}
    .brand {{ font-size: 12px; text-transform: uppercase; letter-spacing: 1.6px; color: var(--accent); font-weight: 700; }}
    h1 {{ font-size: 22px; margin-top: 4px; }}
    .meta {{ color: var(--muted); font-size: 13px; font-family: Consolas, monospace; margin-top: 4px; }}
    .score-badge {{ display: flex; align-items: center; gap: 14px; background: var(--soft); border: 1px solid var(--border); padding: 12px 18px; border-radius: 14px; }}
    .grade {{ font-size: 30px; font-weight: 900; color: {score_color}; font-family: Consolas, monospace; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }}
    .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 16px; }}
    .kpi .num {{ font-size: 26px; font-weight: 800; font-family: Consolas, monospace; }}
    .kpi .lbl {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.8px; }}
    .controls {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; }}
    .pills {{ display: flex; flex-wrap: wrap; gap: 6px; }}
    button.pill {{ background: var(--soft); color: var(--muted); border: 1px solid var(--border); padding: 7px 13px; border-radius: 999px; font-size: 12px; font-weight: 700; cursor: pointer; }}
    button.pill.active {{ background: var(--accent); color: #06121f; border-color: var(--accent); }}
    input.search {{ background: var(--soft); border: 1px solid var(--border); color: var(--text); padding: 8px 14px; border-radius: 10px; font-size: 13px; min-width: 240px; }}
    .finding {{ background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 18px; display: flex; flex-direction: column; gap: 8px; }}
    .f-head {{ display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; align-items: center; }}
    .sev {{ font-size: 11px; font-weight: 800; padding: 3px 9px; border-radius: 999px; font-family: Consolas, monospace; }}
    .sev.CRITICAL {{ background: rgba(239,68,68,0.16); color: var(--crit); border: 1px solid var(--crit); }}
    .sev.HIGH {{ background: rgba(249,115,22,0.16); color: var(--high); border: 1px solid var(--high); }}
    .sev.MEDIUM {{ background: rgba(234,179,8,0.16); color: var(--med); border: 1px solid var(--med); }}
    .sev.LOW, .sev.INFO {{ background: rgba(56,189,248,0.16); color: var(--low); border: 1px solid var(--low); }}
    .tag {{ font-size: 11px; font-family: Consolas, monospace; color: var(--muted); background: var(--soft); border: 1px solid var(--border); padding: 2px 8px; border-radius: 6px; }}
    pre.snip {{ background: var(--soft); border: 1px solid var(--border); padding: 10px 12px; border-radius: 9px; font-family: Consolas, monospace; font-size: 12.5px; color: #7dd3fc; overflow-x: auto; }}
    pre.flow {{ color: #fbbf24; }}
    .fix {{ font-size: 13px; color: #86efac; background: rgba(34,197,94,0.08); border: 1px solid rgba(34,197,94,0.25); padding: 10px 12px; border-radius: 9px; white-space: pre-wrap; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header class="card top">
      <div>
        <div class="brand">Khopesh v{html.escape(__version__)} &middot; Executive Security Report</div>
        <h1>Target: {html.escape(report.target_path)}</h1>
        <div class="meta">Scanned {report.files_scanned} {unit_word} in {report.duration_seconds:.2f}s &middot; {html.escape(report.scanned_at)} &middot; Engines: {html.escape(", ".join(report.engines_enabled))}</div>
      </div>
      <div class="score-badge">
        <div>
          <div style="font-size:11px;color:var(--muted);text-transform:uppercase;">Posture Score</div>
          <div style="font-size:20px;font-weight:800;font-family:Consolas,monospace;">{score} / 100</div>
        </div>
        <div class="grade">{grade}</div>
      </div>
    </header>

    {warnings_html}

    <section class="kpis">
      <div class="kpi"><div class="num" style="color:var(--crit)">{counts['CRITICAL']}</div><div class="lbl">Critical</div></div>
      <div class="kpi"><div class="num" style="color:var(--high)">{counts['HIGH']}</div><div class="lbl">High</div></div>
      <div class="kpi"><div class="num" style="color:var(--med)">{counts['MEDIUM']}</div><div class="lbl">Medium</div></div>
      <div class="kpi"><div class="num" style="color:var(--low)">{counts['LOW']}</div><div class="lbl">Low</div></div>
      <div class="kpi"><div class="num" style="color:#f43f5e">{report.kev_count}</div><div class="lbl">CISA KEV</div></div>
      <div class="kpi"><div class="num" style="color:var(--muted)">{report.policy_count}</div><div class="lbl">Policy (not scored)</div></div>
      <div class="kpi"><div class="num" style="color:var(--muted)">{report.weak_count}</div><div class="lbl">Weak source (LOW)</div></div>
      <div class="kpi"><div class="num" style="font-size:18px">{cats['SAST']}/{cats['SECRETS']}/{cats['SCA']}/{cats['CONFIG']}/{cats['CICD']}</div><div class="lbl">SAST/SEC/SCA/CFG/CICD</div></div>
      <div class="kpi"><div class="num" style="font-size:18px">{cats['PCAP']}/{cats['NETWORK']}/{cats['WEB']}</div><div class="lbl">PCAP / HOST / WEB</div></div>
    </section>

    {hosts_html}

    <section class="card controls">
      <div class="pills" id="sev-pills">
        <button class="pill active" data-sev="ALL">All ({report.reported_count})</button>
        <button class="pill" data-sev="KEV">CISA KEV ({report.kev_count})</button>
        <button class="pill" data-sev="POLICY">Policy ({report.policy_count})</button>
        <button class="pill" data-sev="WEAK">Weak source ({report.weak_count})</button>
        <button class="pill" data-sev="CRITICAL">Critical ({counts['CRITICAL']})</button>
        <button class="pill" data-sev="HIGH">High ({counts['HIGH']})</button>
        <button class="pill" data-sev="MEDIUM">Medium ({counts['MEDIUM']})</button>
        <button class="pill" data-sev="LOW">Low ({counts['LOW']})</button>
        <button class="pill" data-sev="INFO">Info ({counts['INFO']})</button>
      </div>
      <input id="q" class="search" type="search" placeholder="Filter by file, CWE, CVE, or rule..." />
    </section>

    <main id="list" style="display:flex;flex-direction:column;gap:12px;"></main>

    <section id="weak-wrap" style="display:none;">
      <h2 style="font-size:16px;margin:6px 0 10px;">Weak-source findings
        <span class="tag">LOW confidence &middot; not scored</span>
      </h2>
      <p style="font-size:13px;color:var(--muted);margin-bottom:10px;">
        These paths start at a local file, an environment variable or a stream: configuration the operator
        controls rather than request data. Run with <code>--no-weak-sources</code> to hide them.
      </p>
      <div id="weaklist" style="display:flex;flex-direction:column;gap:12px;"></div>
    </section>
  </div>

  <script>
    const DATA = {findings_json};
    let activeSev = "ALL";
    let query = "";
    const esc = s => String(s || "").replace(/[&<>"']/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;","\\"":"&quot;","'":"&#39;"}})[c]);

    function matches(f) {{
      if (activeSev === "KEV" && !f.kev) return false;
      if (activeSev === "POLICY" && !f.policy) return false;
      if (activeSev === "WEAK" && !f.weak) return false;
      if (activeSev !== "ALL" && activeSev !== "KEV" && activeSev !== "POLICY" && activeSev !== "WEAK" && f.severity !== activeSev) return false;
      if (!query) return true;
      const hay = `${{f.rule_id}} ${{f.title}} ${{f.file_path}} ${{f.cwe}} ${{f.cve}} ${{f.category}}`.toLowerCase();
      return hay.includes(query);
    }}

    function card(f) {{
      return `
        <article class="finding">
          <div class="f-head">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              <span class="sev ${{esc(f.severity)}}">${{esc(f.severity)}}</span>
              ${{f.kev ? `<span class="sev CRITICAL">CISA KEV</span>` : ""}}
              ${{f.policy ? `<span class="sev INFO">POLICY</span>` : ""}}
              ${{f.weak ? `<span class="sev INFO">WEAK SOURCE</span>` : ""}}
              <strong style="font-size:15px;">${{esc(f.title)}}</strong>
              <span class="tag">${{esc(f.rule_id)}}</span>
              <span class="tag">${{esc(f.category)}}</span>
              ${{f.cwe ? `<span class="tag">${{esc(f.cwe)}}</span>` : ""}}
              ${{f.cve ? `<span class="tag" style="color:#fca5a5;">${{esc(f.cve)}}</span>` : ""}}
              ${{typeof f.epss === "number" ? `<span class="tag" style="color:#fde047;">EPSS ${{(f.epss * 100).toFixed(1)}}%</span>` : ""}}
            </div>
            <code class="tag">${{esc(f.file_path)}}:${{f.line}}</code>
          </div>
          <div style="font-size:13.5px;color:var(--muted);">${{esc(f.description)}}</div>
          ${{f.snippet ? `<pre class="snip">${{esc(f.snippet)}}</pre>` : ""}}
          ${{Array.isArray(f.dataflow) && f.dataflow.length ? `<pre class="snip flow">${{f.dataflow.map(s => `${{esc(s.file)}}:${{s.line}}  ${{esc(s.label)}}`).join(String.fromCharCode(10))}}</pre>` : ""}}
          <div class="fix"><strong>How to Close / Remediation:</strong>
${{esc(f.remediation)}}</div>
        </article>
      `;
    }}

    function render() {{
      const list = document.getElementById("list");
      const weakList = document.getElementById("weaklist");
      const weakWrap = document.getElementById("weak-wrap");
      const showWeak = activeSev === "ALL" || activeSev === "WEAK";
      const scored = DATA.filter(f => !f.weak && matches(f));
      const weak = showWeak ? DATA.filter(f => f.weak && matches(f)) : [];

      list.innerHTML = scored.length
        ? scored.map(card).join("")
        : `<div class="card" style="text-align:center;color:var(--muted);">No matching findings.</div>`;
      weakWrap.style.display = weak.length ? "block" : "none";
      weakList.innerHTML = weak.map(card).join("");
    }}

    document.querySelectorAll("#sev-pills .pill").forEach(btn => {{
      btn.onclick = () => {{
        document.querySelectorAll("#sev-pills .pill").forEach(b => b.classList.remove("active"));
        btn.classList.add("active");
        activeSev = btn.dataset.sev || "ALL";
        render();
      }};
    }});
    document.getElementById("q").oninput = e => {{ query = e.target.value.trim().toLowerCase(); render(); }};
    render();
  </script>
</body>
</html>
"""
