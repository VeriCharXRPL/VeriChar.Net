#!/usr/bin/env python3
"""Build HURDLES_AND_ANSWERS.md and hurdles.html from scripts/hurdles_content.py.

Usage (needs: pip install markdown):
  python3 scripts/build-hurdles-page.py .

The Markdown file and the web page share one source of text, and the FAQPage JSON-LD in the
page is generated from the same HTML that is shown to visitors, so the structured data always
matches the visible answers."""
import html, json, re, sys
from pathlib import Path
import markdown

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hurdles_content as C

REPO = Path(sys.argv[1]).resolve()
SITE = "https://verichar.net"
GH = "https://github.com/VeriCharXRPL/VeriChar.Net/blob/main/"
# Unpublished repo docs live under docs/; root files keep their original GitHub paths.
GH_PATHS = {
    "LEGAL_AND_AUDIT_BRIEFING.md": "docs/LEGAL_AND_AUDIT_BRIEFING.md",
    "LEGAL_COUNSEL_OUTREACH_PACKET.md": "docs/LEGAL_COUNSEL_OUTREACH_PACKET.md",
    "ORACLE_PARTNER_SELECTION_RUBRIC.md": "archive/ORACLE_PARTNER_SELECTION_RUBRIC.md",
    "OPS_DRILL_EVIDENCE_2026-12-01.md": "docs/OPS_DRILL_EVIDENCE_2026-12-01.md",
    "VERICARE_PLAN.md": "vericare/VERICARE_PLAN.md",
    "README.md": "README.md",
    "SECURITY.md": "SECURITY.md",
    "LICENSING.md": "LICENSING.md",
}
WP_VERSION = "0.9.3"
WP_MD = f"verichar-whitepaper-v{WP_VERSION}.md"

# Documents the static site publishes (see scripts/publish-static-site.sh); anything else links to GitHub.
PUBLISHED = {"ARCHITECTURAL_STATEMENT.md", "MAINNET_READINESS.md", "DONATION_RAILS.md", "SECURITY_AUDIT_SCOPE.md",
             "PRIVACY_DATA_MAP.md", "KEY_CEREMONY_PROTOCOL.md",
             "INCIDENT_RESPONSE_RUNBOOK.md"}
LABELS = {
    "ARCHITECTURAL_STATEMENT.md": "Architectural Statement",
    "MAINNET_READINESS.md": "Mainnet readiness checklist",
    "DONATION_RAILS.md": "Donation rails",
    "SECURITY_AUDIT_SCOPE.md": "Security audit scope",
    "PRIVACY_DATA_MAP.md": "Privacy data map",
    "LEGAL_AND_AUDIT_BRIEFING.md": "Legal and audit briefing",
    "KEY_CEREMONY_PROTOCOL.md": "Key ceremony protocol",
    "INCIDENT_RESPONSE_RUNBOOK.md": "Incident response runbook",
    "LEGAL_COUNSEL_OUTREACH_PACKET.md": "Legal counsel packet",
    "ORACLE_PARTNER_SELECTION_RUBRIC.md": "Oracle partner selection rubric",
    "OPS_DRILL_EVIDENCE_2026-12-01.md": "December 1, 2026 Testnet drill record",
    "README.md": "README",
    "SECURITY.md": "Security policy",
    "VERICARE_PLAN.md": "VeriCare plan",
}

def source_link(tok, target):
    if tok == "{{wp}}":
        if target == "html":
            return ("White paper (v%s)" % WP_VERSION, "/verichar-whitepaper.html")
        return ("White paper (v%s)" % WP_VERSION, WP_MD)
    name = tok[len("{{doc:"):-2]
    if name == "enterprise":
        return ("Enterprise analytics portal", "/enterprise" if target == "html" else SITE + "/enterprise")
    gh_name = GH_PATHS.get(name, name)
    if target == "html":
        url = ("/" + name) if name in PUBLISHED else GH + gh_name
    elif name == "LEGAL_AND_AUDIT_BRIEFING.md":
        # No longer published on verichar.net; the Markdown twin links to the GitHub copy.
        url = GH + gh_name
    elif name in ("README.md", "SECURITY.md", "LICENSING.md", "VERICARE_PLAN.md",
                  "LEGAL_COUNSEL_OUTREACH_PACKET.md", "OPS_DRILL_EVIDENCE_2026-12-01.md"):
        # Full GitHub URLs so these links also work where the Markdown is served (verichar.net root).
        url = GH + gh_name
    else:
        url = name
    return (LABELS[name], url)

def fix_md_links(text, target):
    if target == "md":
        text = text.replace("](/", "](" + SITE + "/")
    return text

def render_md(text):
    m = markdown.Markdown(extensions=["sane_lists"], output_format="html")
    return m.convert(text)

def inline(text):
    out = render_md(text).strip()
    return out[3:-4] if out.startswith("<p>") and out.endswith("</p>") else out

def to_text(fragment):
    """Visible text of an HTML fragment: block tags -> space, inline tags dropped, entities decoded, whitespace collapsed."""
    t = re.sub(r"</?(?:p|li|ul|ol|div|br|h[1-6]|tr|td|th|table|article)\b[^>]*>", " ", fragment)
    t = re.sub(r"<[^>]+>", "", t)
    return re.sub(r"\s+", " ", html.unescape(t)).strip()

all_items = [it for sec in C.SECTIONS for it in sec["items"]]

# ------------------------------------------------------------------ Markdown
def build_md():
    out = []
    out.append('<p align="center"><img src="../assets/logo-hero-recolored.png" alt="VeriChar.Net" width="220"></p>\n')
    out.append("# Hard Questions, Straight Answers\n")
    out.append("**Known hurdles for verifiable charity on the XRP Ledger, and how VeriChar addresses each one.**\n")
    out.append(f"Brianne Salato — Founder and Architect, VeriChar.Net · {C.DATE} · Draft · published at [verichar.net/hurdles]({SITE}/hurdles)\n")
    out.append("Anyone who looks hard at charity on a blockchain asks the same questions. This page states each one fairly and answers it from what VeriChar's code, tests, and documents actually show. Every answer carries a status label, so you can see what is built, what is waiting on someone else, and what is still open.\n")
    out.append("> **VeriChar is in development on XRPL Testnet.** No real donations or Mainnet funds are processed, and all four product doors (accept donations, mark a charity verified, issue tax receipts, submit ledger transactions) are closed in the code. This page is **not legal, tax, financial, or investment advice.**\n")
    out.append("## The short version\n")
    for s in C.SHORT_VERSION:
        out.append(f"- {s}")
    out.append("\n## Status labels\n")
    out.append("| Label | Meaning |\n|---|---|")
    for k, (lab, desc) in C.STATUSES.items():
        out.append(f"| **{lab}** | {desc} |")
    out.append("\n## At a glance\n")
    out.append("| Question | Status |\n|---|---|")
    for it in all_items:
        out.append(f"| [{it['q']}](#{it['id']}) | {C.STATUSES[it['status']][0]} |")
    out.append("")
    for sec in C.SECTIONS:
        out.append(f"\n## {sec['title']}\n")
        for it in sec["items"]:
            out.append(f'<a id="{it["id"]}"></a>\n### {it["q"]}\n')
            out.append(f"**Status: {C.STATUSES[it['status']][0]}.**\n")
            out.append(f"**The concern.** {it['concern']}\n")
            out.append(fix_md_links(it["answer"], "md") + "\n")
            out.append(f"**What is still open.** {fix_md_links(it['open'], 'md')}\n")
            links = ", ".join(f"[{l}]({u})" for l, u in (source_link(t, "md") for t in it["sources"]))
            out.append(f"*Where to check:* {links}\n")
    out.append("---\n")
    out.append(f"The backend test suite reports **1,714 backend tests and 111 mobile tests passing** as of December 25, 2026, run with `XRPL_WS_URL=wss://testnet.xrpl-labs.com RUN_LIVE_TESTNET=1 npm test`, including live XRP Ledger Testnet checks. That shows the mechanics work on Testnet. It is not a security audit, a legal opinion, or Mainnet certification.\n")
    out.append("This page invents no customers, partners, traction, or legal conclusions. If an answer here ever differs from the [white paper](" + WP_MD + ") or the [Mainnet readiness checklist](MAINNET_READINESS.md), those documents and the live readiness API control, and this page will be corrected.\n")
    out.append("Questions or corrections: [VeriChar@proton.me](mailto:VeriChar@proton.me) · [@vericharonchain](https://x.com/vericharonchain) · [verichar.net](https://verichar.net)\n")
    return "\n".join(out)

# ------------------------------------------------------------------ HTML
CSS = r"""
:root{--navy:#0a2540;--ink:#eef1f6;--soft:#dbe5f5;--muted:#9fb4d3;--red:#c8102e;--teal:#19c3b0;--gold:#e3c16f;--gold2:#d4af37;--goldsoft:#f3dfa5;color-scheme:dark}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--navy);color:var(--ink);font:400 16px/1.6 'Instrument Sans',system-ui,sans-serif;padding:env(safe-area-inset-top) env(safe-area-inset-right) env(safe-area-inset-bottom) env(safe-area-inset-left)}
header.top{border-bottom:2px solid var(--gold2);box-shadow:0 1px 0 rgba(227,193,111,.22)}
header.top .in{max-width:900px;margin:0 auto;padding:10px 16px;display:flex;align-items:center;justify-content:space-between;gap:10px}
.brand{display:flex;align-items:center;gap:8px;color:#fff;text-decoration:none;white-space:nowrap}
.brand img{height:38px;width:auto;display:block;filter:drop-shadow(0 0 10px rgba(227,193,111,.35))}
.brand .wordmark{font:600 22px/1.1 'Newsreader',Georgia,serif;letter-spacing:.02em;text-shadow:-1px -1px 0 var(--navy),1px -1px 0 var(--navy),-1px 1px 0 var(--navy),1px 1px 0 var(--navy),0 0 1px var(--navy)}
.wm-veri{color:#00a054}.wm-char{color:#7aa7ff}.wm-net{color:#fff}
.toplinks{display:flex;gap:14px;font-size:14px}
.toplinks a{color:var(--goldsoft);text-decoration:none}
.toplinks a:hover,.toplinks a[aria-current]{text-decoration:underline}
main{max-width:780px;margin:0 auto;padding:28px 16px 48px}
h1{font:600 clamp(28px,5vw,40px)/1.15 'Newsreader',Georgia,serif;color:var(--gold);letter-spacing:-.02em;margin:0 0 6px}
h2{font:600 clamp(21px,3.5vw,26px)/1.2 'Newsreader',Georgia,serif;color:var(--goldsoft);margin:38px 0 8px;letter-spacing:-.01em}
h3{font:600 clamp(18px,3vw,21px)/1.3 'Newsreader',Georgia,serif;color:#fff;margin:0 0 8px}
p,li{color:var(--soft)}
p{margin:0 0 12px}
ul,ol{margin:0 0 12px;padding-left:22px}
li{margin:4px 0}
a{color:var(--teal)}
.lede{font-size:18px;color:var(--soft)}
.meta{color:var(--muted);font-size:14px;margin:0 0 18px}
.draft{border:1px solid var(--gold2);background:rgba(212,175,55,.10);border-radius:12px;padding:12px 14px;margin:14px 0 18px;color:var(--goldsoft)}
.draft b{color:#fff}
.box{border:1px solid rgba(227,193,111,.28);background:rgba(255,255,255,.04);border-radius:12px;padding:12px 16px;margin:12px 0}
.box p:last-child,.box ul:last-child{margin-bottom:0}
table{width:100%;border-collapse:collapse;margin:8px 0 14px;font-size:14.5px}
th,td{text-align:left;vertical-align:top;padding:8px 10px;border-top:1px solid rgba(227,193,111,.22);color:var(--soft)}
th{color:var(--goldsoft);font-weight:600;border-top:0;border-bottom:1px solid rgba(227,193,111,.45)}
code{font-size:.92em;background:rgba(255,255,255,.08);padding:1px 5px;border-radius:5px;overflow-wrap:anywhere}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;font:600 13px/1.5 'Instrument Sans',sans-serif;border:0;white-space:nowrap}
.b-designed{color:#7ff0c2;border-color:rgba(127,240,194,.55);background:rgba(25,195,176,.12)}
.b-waiting{color:var(--goldsoft);border-color:rgba(243,223,165,.6);background:rgba(212,175,55,.14)}
.b-legal{color:#ffb3a7;border-color:rgba(255,179,167,.6);background:rgba(200,16,46,.16)}
.b-open{color:#b9cdf0;border-color:rgba(185,205,240,.55);background:rgba(120,150,210,.14)}
article.h{border:1px solid rgba(227,193,111,.28);background:rgba(255,255,255,.035);border-radius:14px;padding:18px 18px 12px;margin:16px 0;scroll-margin-top:12px}
.concern{color:var(--muted);font-size:15px;margin:0 0 12px;padding-left:12px;border-left:3px solid var(--gold2)}
.concern b{color:var(--goldsoft)}
.stat{margin:0 0 10px}
.ans>p:last-child,.ans>ul:last-child{margin-bottom:12px}
.open{border-top:1px dashed rgba(227,193,111,.35);margin-top:6px;padding-top:10px;font-size:15px}
.open p{margin:0 0 8px;color:var(--soft)}
.open b{color:var(--goldsoft)}
.src{font-size:14px;color:var(--muted);margin:0 0 6px}
.keytable td:first-child{white-space:nowrap}
@media(max-width:420px){header.top .in{flex-wrap:wrap}.toplinks{flex-wrap:wrap;gap:6px 10px;justify-content:flex-end}}
@media(max-width:560px){.brand .wordmark{font-size:17px}.brand img{height:30px}.keytable td:first-child{white-space:normal}.badge{white-space:normal}}
@media print{
:root{color-scheme:light}
@page{size:Letter;margin:16mm 15mm}
body{background:#fff;color:#1c2530;font-size:10.5pt;line-height:1.5}
header.top,.cta{display:none}
a{color:#0044a0}
h1{color:#0a2540}h2{color:#0a2540;border-bottom:2px solid #d4af37;padding-bottom:3px;break-after:avoid}h3{color:#0a2540}
p,li,td,th{color:#1c2530}
.lede,.meta,.concern,.src{color:#44546a}
.concern b,.open b,th{color:#7a5d10}
.draft,.box,article.h{background:#fff;border-color:#c9d3e0}
.draft{background:#fbf5df;border-color:#d4af37}.draft b{color:#0a2540}
code{background:#eef2f7;color:#12314f}
th,td{border-top-color:#d9e0ea}
article.h{break-inside:avoid-page}
.badge{color:#0a2540!important;background:#fff!important}
.b-designed{border-color:#0f8f81!important}.b-waiting{border-color:#b8912a!important}.b-legal{border-color:#c8102e!important}.b-open{border-color:#5b6b80!important}
footer.site,footer.site a{color:#44546a}
}
footer.site{border-top:1px solid rgba(212,175,55,.28);padding:18px 16px 26px;text-align:center;color:var(--muted);font-size:14px;line-height:1.7}
footer.site a{color:var(--teal);text-decoration:none}
footer.site a:hover{text-decoration:underline}
.cta{display:inline-block;margin:6px 8px 0 0;padding:10px 18px;border:1px solid var(--gold);border-radius:10px;background:linear-gradient(135deg,#f8ebc2,var(--gold2));color:#1b1406;font:600 15px 'Instrument Sans',sans-serif;text-decoration:none}
"""

TITLE = "Blockchain Charity: Hard Questions, Straight Answers | VeriChar.Net"
DESC = ("Straight answers on blockchain charity: delivery proof, crypto friction, tax records, custody, oracles, "
        "price risk. What is built and what is still open.")
OG_DESC = "Known hurdles for verifiable charity on the XRP Ledger, and how VeriChar answers each one. Built, waiting, or open, labeled honestly."

def build_html():
    faq = []
    cards = []
    for sec in C.SECTIONS:
        cards.append(f"<h2>{html.escape(sec['title'])}</h2>")
        for it in sec["items"]:
            lab = C.STATUSES[it["status"]][0]
            ans_html = render_md(it["answer"])
            ans_block = (f'<div class="ans"><p class="stat"><b>Status:</b> <span class="badge b-{it["status"]}">{html.escape(lab)}</span></p>'
                         f'{ans_html}'
                         f'<div class="open"><p><b>What is still open.</b> {inline(it["open"])}</p></div></div>')
            faq.append({"@type": "Question", "name": it["q"],
                        "acceptedAnswer": {"@type": "Answer", "text": to_text(ans_block)}})
            srcs = " · ".join(f'<a href="{html.escape(u)}">{html.escape(l)}</a>' for l, u in (source_link(t, "html") for t in it["sources"]))
            cards.append(
                f'<article class="h" id="{it["id"]}">\n<h3>{html.escape(it["q"])}</h3>\n'
                f'<p class="concern"><b>The concern.</b> {html.escape(it["concern"])}</p>\n'
                f'{ans_block}\n<p class="src">Where to check: {srcs}</p>\n</article>')
    short = "".join(f"<li>{inline(s)}</li>" for s in C.SHORT_VERSION)
    key = "".join(f'<tr><td><span class="badge b-{k}">{html.escape(lab)}</span></td><td>{html.escape(desc)}</td></tr>'
                  for k, (lab, desc) in C.STATUSES.items())
    quick = "".join(f"<h3>{html.escape(q)}</h3>\n<p>{html.escape(a)}</p>\n" for q, a in C.QUICK_ANSWERS)
    for q, a in C.QUICK_ANSWERS:  # same strings as the visible text, merged into the single FAQPage
        faq.append({"@type": "Question", "name": q, "acceptedAnswer": {"@type": "Answer", "text": a}})
    glance = "".join(f'<tr><td><a href="#{it["id"]}">{html.escape(it["q"])}</a></td><td><span class="badge b-{it["status"]}">{html.escape(C.STATUSES[it["status"]][0])}</span></td></tr>'
                     for it in all_items)
    ld = {
        "@context": "https://schema.org",
        "@graph": [
            {"@type": "WebPage", "@id": SITE + "/hurdles#webpage", "url": SITE + "/hurdles", "name": TITLE,
             "description": DESC, "inLanguage": "en-US", "datePublished": "2026-12-05", "dateModified": "2026-12-05",
             "isPartOf": {"@id": SITE + "/#organization"},
             "author": {"@type": "Person", "name": "Brianne Salato", "jobTitle": "Founder and Architect",
                        "worksFor": {"@id": SITE + "/#organization"}},
             "mainEntity": {"@id": SITE + "/hurdles#faq"}},
            {"@type": "FAQPage", "@id": SITE + "/hurdles#faq", "url": SITE + "/hurdles", "name": "Hard Questions, Straight Answers",
             "mainEntity": faq},
        ],
    }
    ld_json = json.dumps(ld, ensure_ascii=False, indent=1).replace("</", "<\\/")
    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Blockchain Charity: Hard Questions Answered | VeriChar</title>
<meta name="description" content="Straight answers on blockchain charity: delivery proof, crypto friction, tax records, custody, oracles, price risk. Each marked built, waiting, or open.">
<link rel="canonical" href="{SITE}/hurdles">
<meta name="robots" content="index,follow,max-image-preview:large">
<meta property="og:type" content="article">
<meta property="og:site_name" content="VeriChar">
<meta property="og:title" content="Blockchain Charity: Hard Questions Answered | VeriChar">
<meta property="og:description" content="Straight answers on blockchain charity: delivery proof, crypto friction, tax records, custody, oracles, price risk. Each marked built, waiting, or open.">
<meta property="og:url" content="{SITE}/hurdles">
<meta property="og:image" content="{SITE}/og-card-v2.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:type" content="image/png">
<meta property="og:image:alt" content="VeriChar.Net: Proof over promises. Verifiable charity on the XRP Ledger.">
<meta property="og:locale" content="en_US">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:site" content="@VeriCharOnChain">
<meta name="twitter:title" content="Blockchain Charity: Hard Questions Answered | VeriChar">
<meta name="twitter:description" content="Straight answers on blockchain charity: delivery proof, crypto friction, tax records, custody, oracles, price risk. Each marked built, waiting, or open.">
<meta name="twitter:image" content="{SITE}/og-card-v2.png">
<meta name="twitter:image:alt" content="VeriChar.Net: Proof over promises. Verifiable charity on the XRP Ledger.">
<meta name="author" content="Brianne Salato">
<meta name="theme-color" content="#0a2540">
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" type="image/png" href="/assets/favicon.png">
<link rel="apple-touch-icon" href="/assets/apple-touch-icon.png">
<meta property="article:published_time" content="2026-12-05">
<meta property="article:author" content="Brianne Salato">
<script type="application/ld+json">
{ld_json}
</script>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Newsreader:wght@500;600&family=Instrument+Sans:wght@400;500;600&display=swap" rel="stylesheet">
<style>{CSS}
/* Touch targets: buttons, fields and pill links are at least 44px tall. */
button,input:not([type=checkbox]):not([type=radio]):not([type=range]):not([type=hidden]),select,textarea,a.btn,.btn,a.pill,.xrplbadge{{min-height:44px!important}}
</style>
</head>
<body>
<header class="top"><div class="in">
 <a class="brand" href="/" aria-label="VeriChar.Net home"><img src="/assets/logo-mark.png" alt=""><span class="wordmark"><span class="wm-veri">Veri</span><span class="wm-char">Char</span><span class="wm-net">.Net</span></span></a>
 <div class="toplinks"><a href="/verichar-whitepaper.html">Whitepaper</a><a href="/hurdles" aria-current="page">Hard questions</a><a href="/privacy">Privacy</a></div>
</div></header>
<main>
<h1>Hard Questions, Straight Answers</h1>
<p class="meta">Known hurdles for verifiable charity on the XRP Ledger, and how VeriChar addresses each one · By Brianne Salato, Founder and Architect · {C.DATE}</p>
<p class="lede">Anyone who looks hard at charity on a blockchain asks the same questions. This page states each one fairly and answers it from what VeriChar's code, tests, and documents actually show. Every answer carries a status label, so you can see what is built, what is waiting on someone else, and what is still open.</p>
<div class="draft" role="note"><b>VeriChar is in development on XRPL Testnet.</b> No real donations or Mainnet funds are processed, and the product doors for accepting donations, issuing tax receipts, marking a charity verified, and submitting ledger transactions are closed in the code. This page is <b>not legal, tax, financial, or investment advice</b>.</div>

<h2 id="short-version">The short version</h2>
<div class="box"><ul>{short}</ul></div>

<h2 id="quick-answers">Quick answers</h2>
{quick}
<h2 id="status-key">What the status labels mean</h2>
<table class="keytable"><tbody>{key}</tbody></table>

<h2 id="at-a-glance">All questions at a glance</h2>
<table><thead><tr><th>Question</th><th>Status</th></tr></thead><tbody>{glance}</tbody></table>

{chr(10).join(cards)}

<h2 id="evidence">The evidence behind this page</h2>
<p>The backend test suite reports <b>1,714 backend tests and 111 mobile tests passing</b> as of December 25, 2026, including live XRP Ledger Testnet checks. That shows the mechanics work on Testnet. It is not a security audit, a legal opinion, or Mainnet certification. This page invents no customers, partners, traction, or legal conclusions. If an answer here ever differs from the <a href="/verichar-whitepaper.html">white paper</a> or the live <a href="https://api.verichar.net/v1/mainnet/readiness" rel="noopener noreferrer">Mainnet readiness API</a>, those control, and this page will be corrected.</p>
<p><a class="cta" href="/verichar-whitepaper.html">Read the white paper</a><a class="cta" href="/MAINNET_READINESS.md">See the readiness checklist</a></p>
<p>Questions or corrections: <a href="mailto:VeriChar@proton.me">VeriChar@proton.me</a> · <a href="https://x.com/vericharonchain" rel="noopener noreferrer">@vericharonchain</a>. Also available as <a href="/HURDLES_AND_ANSWERS.md">Markdown</a>.</p>
</main>
<footer class="site">
 VeriChar.Net · Verifiable charity on chain · XRPL Testnet only · no real donations<br>
 <a href="/">verichar.net</a> · <a href="/hurdles">Hard questions</a> · <a href="/privacy">Privacy Policy</a> · <a href="/terms">Terms of Use</a> · <a href="mailto:VeriChar@proton.me">VeriChar@proton.me</a> · <a href="https://x.com/vericharonchain" rel="noopener noreferrer">@vericharonchain</a>
</footer>
</body>
</html>
"""
    return page

(REPO / "docs" / "HURDLES_AND_ANSWERS.md").write_text(build_md(), encoding="utf-8")
(REPO / "web" / "hurdles.html").write_text(build_html(), encoding="utf-8")
print("ok", len(all_items), "hurdles")
