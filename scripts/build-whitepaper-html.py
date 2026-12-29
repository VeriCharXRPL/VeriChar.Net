#!/usr/bin/env python3
"""Build the VeriChar white paper v0.9.3 as a standalone HTML page and a print HTML for PDF.
Formatting only: the Markdown text is converted as-is.

Usage (needs: pip install markdown; Google Chrome for the PDF):
  python3 scripts/build-whitepaper-html.py . /tmp/wp-print.html
  google-chrome --headless=new --no-pdf-header-footer \
    --print-to-pdf=verichar-whitepaper-v0.9.3.pdf file:///tmp/wp-print.html
Run Chrome from the repo root copy of the print file if the logo is missing
(the print HTML references assets/logo-hero-recolored.png relatively)."""
import re, sys, html
from pathlib import Path
import markdown
from markdown.extensions.toc import TocExtension

REPO = Path(sys.argv[1])
SRC = REPO / "docs" / "verichar-whitepaper-v0.9.3.md"
OUT_HTML = REPO / "web" / "verichar-whitepaper.html"
OUT_PRINT = Path(sys.argv[2])  # print version (not committed)
PDF_NAME = "verichar-whitepaper-v0.9.3.pdf"
MD_NAME = "verichar-whitepaper-v0.9.3.md"
SITE = "https://verichar.net/"

def gh_slug(value, sep="-"):
    # GitHub-style anchors so the paper's own in-page links keep working.
    v = re.sub(r"<[^>]+>", "", value).strip().lower()
    v = re.sub(r"[^\w\- ]", "", v)
    return v.replace(" ", "-")

text = SRC.read_text(encoding="utf-8")
lines = text.splitlines()
split = next(i for i, l in enumerate(lines) if l.strip() == "---")
cover_md = "\n".join(lines[:split])
rest = lines[split + 1:]
exec_i = next(i for i, l in enumerate(rest) if l.startswith("## 1. Executive summary"))
front_md = "\n".join(rest[:exec_i]).strip()
body_md = "\n".join(rest[exec_i:])

def md(s, toc=False):
    exts = ["tables", "fenced_code", "sane_lists"]
    if toc:
        exts.append(TocExtension(slugify=gh_slug, toc_depth="2-3"))
    m = markdown.Markdown(extensions=exts, output_format="html")
    out = m.convert(s)
    return out, (m.toc_tokens if toc else None)

cover_html, _ = md(cover_md)
front_html, front_tokens = md(front_md, toc=True)
body_html, toc_tokens = md(body_md, toc=True)

# Cover: drop the inline logo paragraph (we place the logo ourselves) and tag the title.
cover_html = re.sub(r'<p align="center"><img[^>]*></p>\s*', "", cover_html)
cover_html = cover_html.replace("<h1", '<h1 class="cover-title"', 1)

def toc_list(tokens):
    out = ["<ol>"]
    for t in tokens:
        out.append(f'<li><a href="#{t["id"]}">{t["name"]}</a>')
        if t["children"]:
            out.append(toc_list(t["children"]))
        out.append("</li>")
    out.append("</ol>")
    return "".join(out)

toc_html = toc_list(toc_tokens)
front_toc_html = toc_list(front_tokens)
combined_toc = (
    '<p class="toc-label">Front matter</p>' + front_toc_html +
    '<p class="toc-label">Paper</p>' + toc_html
)

CSS = r"""
:root{--navy:#0a2540;--navy2:#132f52;--ink:#1c2530;--muted:#5b6b80;--line:#d9e0ea;--gold:#b8912a;--gold2:#d4af37;--goldsoft:#f7efd6;--teal:#0f8f81;--green:#00a054;--blue:#0044a0;--code:#f3f6fa}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:#fff;color:var(--ink);font:400 16px/1.62 'Instrument Sans',system-ui,-apple-system,'Segoe UI',sans-serif}
a{color:var(--blue);text-decoration:none;border-bottom:1px solid rgba(0,68,160,.25);overflow-wrap:anywhere}
a:hover{border-bottom-color:var(--blue)}
h1,h2,h3,h4{font-family:'Newsreader',Georgia,serif;color:var(--navy);line-height:1.2;letter-spacing:-.01em}
h2{font-size:1.75em;font-weight:600;margin:2.2em 0 .6em;padding-bottom:.3em;border-bottom:2px solid var(--gold2)}
h3{font-size:1.28em;font-weight:600;margin:1.7em 0 .45em}
p,li{overflow-wrap:break-word}
ul,ol{padding-left:1.4em}
li{margin:.25em 0}
strong{color:#0d1b2a}
hr{border:0;border-top:1px solid var(--line);margin:2.2em 0}
code{font:500 max(.86em,12px)/1.4 'IBM Plex Mono','DejaVu Sans Mono',ui-monospace,monospace;background:var(--code);border:1px solid #e3e9f1;border-radius:4px;padding:.05em .3em;overflow-wrap:anywhere;color:#12314f}
pre{background:var(--navy);color:#e8eef7;border-radius:8px;padding:14px 16px;overflow-x:auto;font-size:13px;line-height:1.45;border-left:4px solid var(--gold2)}
pre code{background:none;border:0;padding:0;color:inherit;font-size:inherit;overflow-wrap:normal;white-space:pre}
table{width:100%;border-collapse:collapse;margin:1.1em 0 1.4em;font-size:max(.9em,14px);line-height:1.45}
thead th{background:var(--navy);color:#fff;font-weight:600;text-align:left;padding:8px 10px;border:1px solid var(--navy)}
td{padding:8px 10px;border:1px solid var(--line);vertical-align:top}
tbody tr:nth-child(even) td{background:#f7f9fc}
td:first-child{font-weight:600;color:var(--navy);width:18%}

/* Cover */
.cover{text-align:center}
.cover .logo{width:220px;height:auto;margin:0 auto 18px;display:block}
.cover .kicker{font:600 12px/1 'Instrument Sans',sans-serif;letter-spacing:.22em;text-transform:uppercase;color:var(--gold)}
.cover h1.cover-title{font-size:2.9em;font-weight:600;margin:.25em 0 .35em;border:0}
.cover p{max-width:40em;margin:.7em auto}
.cover p:first-of-type{font-size:1.15em}
.cover a{border-bottom-color:rgba(0,68,160,.2)}

/* Contents */
.toc h2{margin-top:0}
.toc ol{list-style:none;padding-left:0;margin:0}
.toc>ol>li{margin:.5em 0 .2em;font-weight:600}
.toc>ol>li>a{color:var(--navy)}
.toc ol ol{padding-left:1.2em;margin:.15em 0 .4em;font-weight:400;font-size:.94em}
.toc ol ol li{margin:.12em 0}
.toc a{border:0}
.toc .toc-label{font:600 12px/1.3 'Instrument Sans',sans-serif;letter-spacing:.14em;text-transform:uppercase;color:#7a6016;margin:1em 0 .4em}

/* Web page chrome */
.topbar{position:sticky;top:0;z-index:5;background:var(--navy);color:#fff;border-bottom:2px solid var(--gold2)}
.topbar .in{max-width:1180px;margin:0 auto;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 20px}
.topbar a{color:#fff;border:0}
.brand{display:flex;align-items:center;gap:8px;font:600 20px/1 'Newsreader',Georgia,serif}
.brand img{height:26px;width:auto}
.wm-veri{color:#2fd27f}.wm-char{color:#8fb4ff}.wm-net{color:#fff}
.actions{display:flex;gap:8px;flex-wrap:wrap}
.btn{display:inline-block;padding:7px 13px;border-radius:9px;font:600 13px/1.2 'Instrument Sans',sans-serif;white-space:nowrap}
.btn.gold{background:linear-gradient(135deg,#f8ebc2,var(--gold2));color:#1b1406!important}
.btn.ghost{border:1px solid rgba(255,255,255,.55)!important}
.layout{max-width:1180px;margin:0 auto;display:grid;grid-template-columns:260px minmax(0,1fr);gap:48px;padding:32px 20px 64px}
.layout aside.toc{position:sticky;top:70px;align-self:start;max-height:calc(100vh - 90px);overflow:auto;font-size:14px;padding-right:6px}
.layout aside.toc h2{font-size:1.1em;border:0;padding:0;margin:0 0 .6em;color:#7a6016;text-transform:uppercase;letter-spacing:.14em;font-family:'Instrument Sans',sans-serif}
article{max-width:780px}
.web .cover{background:linear-gradient(165deg,#0a2540 0%,#0d2e52 60%,#103a66 100%);color:#e8eef7;border-radius:14px;padding:40px 32px 30px;margin-bottom:12px}
.web .cover h1.cover-title{color:#fff}
.web .cover strong{color:#fff}
.web .cover a{color:#f3dfa5;border-bottom-color:rgba(243,223,165,.4)}
.web .cover .kicker{color:var(--gold2)}
.web .cover .logo{background:#fff;border-radius:12px;padding:12px 18px;width:210px}
.web .cover .dl{margin-top:20px;display:flex;gap:10px;justify-content:center;flex-wrap:wrap}
.web .cover .dl .btn.ghost{color:#fff}
footer.site{border-top:1px solid var(--line);color:var(--muted);font-size:14px;text-align:center;padding:20px}
@media (max-width:900px){.layout{grid-template-columns:minmax(0,1fr);gap:0}.layout aside.toc{position:static;max-height:280px;border:1px solid var(--line);border-radius:10px;padding:16px;margin-bottom:24px}}
@media (max-width:560px){body{font-size:15px}.web .cover{padding:28px 18px}.cover h1.cover-title{font-size:2.2em}.topbar .in{padding:8px 12px}.brand{font-size:17px}.btn{padding:6px 10px;font-size:12px}table{font-size:max(.82em,14px)}td:first-child{width:auto}article{overflow-wrap:anywhere}.tablewrap{overflow-x:auto}}

/* Print / PDF */
@page{size:Letter;margin:20mm 18mm 20mm 18mm;
  @bottom-left{content:"VeriChar White Paper · Version 0.9.3 (Draft)";font:400 8pt 'Instrument Sans',sans-serif;color:#5b6b80}
  @bottom-right{content:"Page " counter(page) " of " counter(pages);font:400 8pt 'Instrument Sans',sans-serif;color:#5b6b80}
  @top-right{content:"verichar.net";font:600 8pt 'Instrument Sans',sans-serif;color:#b8912a}}
@page :first{margin:0;@bottom-left{content:none}@bottom-right{content:none}@top-right{content:none}}
.print body{font-size:10.2pt;line-height:1.5}
.print .cover{height:279.4mm;padding:30mm 24mm 22mm;display:flex;flex-direction:column;justify-content:center;background:linear-gradient(170deg,#fff 0%,#fff 62%,#f7efd6 100%);border-top:10mm solid var(--navy);position:relative}
.print .cover::after{content:"";position:absolute;left:0;right:0;top:0;height:2mm;background:var(--gold2)}
.print .cover .logo{width:62mm}
.print .cover h1.cover-title{font-size:32pt}
.print .cover p{font-size:10.5pt}
.print .cover p:first-of-type{font-size:12.5pt}
.print .toc{break-after:page;font-size:10pt}
.print .front-matter{break-after:page}
.print .toc ol ol{font-size:9.4pt}
.print h2{font-size:17pt;margin-top:1.5em;break-after:avoid}
.print h2[id="1-executive-summary"],.print h2[id^="appendix"]{break-before:page;margin-top:0}
.print main>h2:first-child{margin-top:0}
.print h3{break-after:avoid}.print h2+p,.print h3+p{break-before:avoid}
.print h3{font-size:12.5pt;break-after:avoid}
.print hr{display:none}
.print pre{font-size:8.2pt;line-height:1.38;break-inside:avoid;white-space:pre;overflow:hidden}
.print table{font-size:8.6pt;break-inside:auto}
.print tr{break-inside:avoid}
.print thead{display:table-header-group}
.print p,.print li{orphans:3;widows:3}
.print a{border:0;color:var(--blue)}
.print code{font-size:.84em}
.print .toc .toc-label,.print .toc h2{letter-spacing:normal}
"""

def page(mode):
    # mode: "web" or "print"
    def fix_links(h):
        if mode == "print":
            # Make relative links absolute so they work from a downloaded PDF.
            return re.sub(r'href="(?!https?:|mailto:|#)([^"]+)"', lambda m: f'href="{SITE}{m.group(1)}"', h)
        return h
    cov = fix_links(cover_html)
    front = fix_links(front_html)
    bod = fix_links(body_html)
    logo = "assets/logo-hero-recolored.png"
    head = f"""<!doctype html>
<html lang="en" class="{mode}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VeriChar White Paper v0.9.3: Verifiable Giving on XRPL</title>
<meta name="description" content="VeriChar white paper v0.9.3 (draft): non-custodial, verifiable charitable giving on the XRP Ledger, with proof of delivery before payment. Testnet only.">
<link rel="canonical" href="{SITE}verichar-whitepaper.html">
<meta name="robots" content="index,follow,max-image-preview:large">
<meta property="og:type" content="article">
<meta property="og:site_name" content="VeriChar">
<meta property="og:title" content="VeriChar White Paper v0.9.3: Verifiable Giving on XRPL">
<meta property="og:description" content="VeriChar white paper v0.9.3 (draft): non-custodial, verifiable charitable giving on the XRP Ledger, with proof of delivery before payment. Testnet only.">
<meta property="og:url" content="{SITE}verichar-whitepaper.html">
<meta property="og:image" content="{SITE}og-card-v2.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:type" content="image/png">
<meta property="og:image:alt" content="VeriChar.Net: Proof over promises. Verifiable charity on the XRP Ledger.">
<meta property="og:locale" content="en_US">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:site" content="@VeriCharOnChain">
<meta name="twitter:title" content="VeriChar White Paper v0.9.3: Verifiable Giving on XRPL">
<meta name="twitter:description" content="VeriChar white paper v0.9.3 (draft): non-custodial, verifiable charitable giving on the XRP Ledger, with proof of delivery before payment. Testnet only.">
<meta name="twitter:image" content="{SITE}og-card-v2.png">
<meta name="twitter:image:alt" content="VeriChar.Net: Proof over promises. Verifiable charity on the XRP Ledger.">
<meta name="author" content="Brianne Salato">
<link rel="icon" type="image/png" href="assets/favicon.png">
<link rel="apple-touch-icon" href="assets/apple-touch-icon.png">
{'<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Newsreader:ital,wght@0,500;0,600;1,500&amp;family=Instrument+Sans:ital,wght@0,400;0,500;0,600;1,400&amp;family=IBM+Plex+Mono:wght@500&amp;display=swap" rel="stylesheet">' if mode == "web" else ''}
<style>{CSS}
/* Touch targets: buttons, fields and pill links are at least 44px tall. */
button,input:not([type=checkbox]):not([type=radio]):not([type=range]):not([type=hidden]),select,textarea,a.btn,.btn,a.pill,.xrplbadge{{min-height:44px!important}}
</style>
</head>
"""
    kicker = ''
    if mode == "web":
        dl = f'<div class="dl"><a class="btn gold" href="{PDF_NAME}" download>Download PDF</a><a class="btn ghost" href="{MD_NAME}">Markdown source</a></div>'
        return head + f"""<body class="web">
<header class="topbar"><div class="in">
  <a class="brand" href="/" aria-label="VeriChar.Net home"><img src="assets/logo-mark.png" alt=""><span><span class="wm-veri">Veri</span><span class="wm-char">Char</span><span class="wm-net">.Net</span></span></a>
  <nav class="actions" aria-label="White paper"><a class="btn ghost" href="/">Home</a><a class="btn gold" href="{PDF_NAME}" download>Download PDF</a></nav>
</div></header>
<div class="layout">
<aside class="toc" aria-label="Contents"><h2>Contents</h2>{combined_toc}</aside>
<article>
<section class="cover"><img class="logo" src="{logo}" alt="VeriChar.Net" width="582" height="380">{kicker}{cov}{dl}</section>
<section class="front-matter">{front}</section>
{bod}
</article>
</div>
<footer class="site">VeriChar.Net · <a href="/">verichar.net</a> · <a href="mailto:VeriChar@proton.me">VeriChar@proton.me</a> · <a href="https://x.com/vericharonchain">@vericharonchain</a> · <a href="/hurdles">Hard questions</a> · <a href="/privacy">Privacy</a> · <a href="/terms">Terms</a> · <a href="{PDF_NAME}" download>PDF</a> · <a href="{MD_NAME}">Markdown</a></footer>
</body>
</html>
"""
    else:
        return head + f"""<body>
<section class="cover"><img class="logo" src="{logo}" alt="VeriChar.Net">{kicker}{cov}</section>
<nav class="toc"><h2>Contents</h2>{combined_toc}</nav>
<section class="front-matter">{front}</section>
<main>{bod}</main>
</body>
</html>
"""

# The first h2 after the TOC starts on its own page already; keep that default.
web = page("web")
# wrap tables for horizontal scroll on small screens (web only)
web = web.replace("<table>", '<div class="tablewrap"><table>').replace("</table>", "</table></div>")
# The committed web page body is maintained directly in verichar-whitepaper.html and has drifted
# from verichar-whitepaper-v0.9.3.md (the Markdown carries later Plan v8 / hardening text that was
# never copied into the HTML). Keep the existing <body> so a rebuild refreshes only the generated
# <head> (SEO tags, CSS) and never silently rewrites the published page text.
if OUT_HTML.exists():
    prev = OUT_HTML.read_text(encoding="utf-8")
    if "</head>" in prev and "</head>" in web:
        web = web[:web.index("</head>")] + prev[prev.index("</head>"):]
OUT_HTML.write_text(web, encoding="utf-8")
OUT_PRINT.write_text(page("print"), encoding="utf-8")
print("ok", len(front_tokens), "front-matter sections,", len(toc_tokens), "top-level paper sections")
