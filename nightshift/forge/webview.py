"""Read-only HTML web view for the local forge.

Every piece of user-supplied content (titles, bodies, comments, labels, diff
lines, file names...) goes through :func:`esc` -- PR bodies in the demo carry
prompt-injection and HTML payloads on purpose.  No external assets, no scripts.
"""

from __future__ import annotations

import hashlib
import html
import re

REFRESH_S = 2


def esc(value) -> str:
    """HTML-escape anything (None -> empty string)."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


CSS = """
:root{--bg:#0d1117;--panel:#161b22;--panel2:#1c2330;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;
--accent:#58a6ff;--add-bg:rgba(46,160,67,.18);--add-fg:#7ee787;--del-bg:rgba(248,81,73,.18);--del-fg:#ffa198;
--hunk:#a5d6ff;--ok:#3fb950;--bad:#f85149;--warn:#d29922}
*{box-sizing:border-box}
.md{line-height:1.55;white-space:normal}.md .mdh{font-weight:700;font-size:15px;margin:2px 0 6px}
.md ul.md{margin:4px 0 4px 18px;padding:0}.md .gap{height:8px}.md code{font-size:12px}
html,body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
header.top{display:flex;align-items:center;gap:12px;padding:12px 28px;background:var(--panel);
border-bottom:1px solid var(--border)}
header.top .logo{font-weight:700;letter-spacing:.3px}
header.top .logo span{color:var(--accent)}
header.top .crumbs{color:var(--muted)}
header.top .live{margin-left:auto;color:var(--muted);font-size:12px}
header.top .live:before{content:"";display:inline-block;width:8px;height:8px;border-radius:50%;
background:var(--ok);margin-right:6px;vertical-align:middle}
main{max-width:1180px;margin:0 auto;padding:22px 28px 60px}
h1{font-size:24px;margin:0 0 6px;font-weight:600;word-wrap:break-word}
h1 .num{color:var(--muted);font-weight:400}
h2{font-size:15px;margin:26px 0 10px;color:var(--muted);text-transform:uppercase;letter-spacing:.8px}
.meta{color:var(--muted);font-size:13px;margin-bottom:10px}
.meta code{background:var(--panel2);padding:1px 6px;border-radius:5px;color:var(--fg)}
.state{display:inline-block;padding:2px 10px;border-radius:999px;background:#238636;color:#fff;
font-size:12px;font-weight:600;margin-right:8px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;margin:10px 0;overflow:hidden}
.card .hd{padding:8px 14px;background:var(--panel2);border-bottom:1px solid var(--border);font-size:13px;
color:var(--muted);display:flex;gap:10px;align-items:center}
.card .hd b{color:var(--fg)}
.card .bd{padding:12px 14px}
.text{white-space:pre-wrap;word-wrap:break-word;font-size:14px;margin:0;font-family:inherit}
.pill{display:inline-block;padding:1px 10px;border-radius:999px;font-size:12px;font-weight:600;
margin:2px 4px 2px 0;border:1px solid transparent}
table.list{width:100%;border-collapse:collapse}
table.list td{padding:10px 14px;border-top:1px solid var(--border);vertical-align:top}
table.list tr:first-child td{border-top:0}
table.list .n{color:var(--muted);width:56px}
table.list .sub{color:var(--muted);font-size:12px}
.statuses .st{display:flex;gap:10px;align-items:center;padding:6px 14px;border-top:1px solid var(--border);font-size:14px}
.statuses .st:first-child{border-top:0}
.dot{width:10px;height:10px;border-radius:50%;flex:none}
.dot.success{background:var(--ok)}.dot.failure,.dot.error{background:var(--bad)}.dot.pending{background:var(--warn)}
.st .ctx{font-weight:600}.st .desc{color:var(--muted)}
.diff{font:13px/1.45 ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace;overflow-x:auto}
.diff .ln{display:flex;white-space:pre}
.diff .no{flex:none;width:52px;padding:0 8px;text-align:right;color:#6e7681;user-select:none;
border-right:1px solid var(--border)}
.diff .code{padding:0 10px;flex:1;min-width:0}
.diff .add{background:var(--add-bg)}.diff .add .code{color:var(--add-fg)}
.diff .del{background:var(--del-bg)}.diff .del .code{color:var(--del-fg)}
.diff .hunk{background:rgba(56,139,253,.12)}.diff .hunk .code{color:var(--hunk)}
.diff .meta-l .code{color:var(--muted)}
.ws{background:rgba(248,81,73,.45)}
.tab{color:#6e7681}
.lc{margin:6px 12px 8px 62px;background:var(--panel2);border:1px solid var(--border);border-left:3px solid var(--accent);
border-radius:8px;padding:8px 12px;font-family:-apple-system,"Segoe UI",Roboto,sans-serif;font-size:13.5px;white-space:normal}
.lc .who{color:var(--muted);font-size:12px;margin-bottom:3px}
.lc .who b{color:var(--fg)}
.empty{color:var(--muted);font-style:italic}
.sha{font-family:ui-monospace,Consolas,monospace}
footer{color:var(--muted);font-size:12px;text-align:center;margin-top:30px}
"""

_SHELL = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="refresh" content="{refresh}">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><style>{css}</style></head>
<body><header class="top"><a class="logo" href="/">night<span>shift</span> forge</a>
<span class="crumbs">{crumbs}</span><span class="live">live &middot; refreshes every {refresh}s</span></header>
<main>{body}</main></body></html>
"""

_LABEL_COLOURS = {
    "ready-to-merge": ("#238636", "#ffffff"),
    "tests-passing": ("#238636", "#ffffff"),
    "tests-failing": ("#da3633", "#ffffff"),
    "needs-human": ("#9e6a03", "#ffffff"),
    "risky": ("#da3633", "#ffffff"),
    "security": ("#da3633", "#ffffff"),
    "injection-suspected": ("#8957e5", "#ffffff"),
    "auto-fixed": ("#1f6feb", "#ffffff"),
    "nightshift-reviewed": ("#30363d", "#e6edf3"),
}


def label_pill(label) -> str:
    name = str(label)
    if name in _LABEL_COLOURS:
        bg, fg = _LABEL_COLOURS[name]
    else:
        hue = int(hashlib.sha1(name.encode("utf-8")).hexdigest()[:4], 16) % 360
        bg, fg = "hsl(%d,55%%,32%%)" % hue, "#ffffff"
    return '<span class="pill" style="background:%s;color:%s">%s</span>' % (bg, fg, esc(name))


def _page(title, crumbs, body) -> str:
    return _SHELL.format(refresh=REFRESH_S, title=esc(title), css=CSS, crumbs=crumbs, body=body)


def render_index(repos: dict) -> str:
    parts = ["<h1>Pull requests</h1>"]
    if not repos:
        parts.append('<p class="empty">No repositories yet. Run the seeder.</p>')
    for name in sorted(repos):
        r = repos[name]
        pulls = sorted(r.get("pulls", {}).values(), key=lambda p: p["number"])
        parts.append("<h2>%s</h2>" % esc(name))
        parts.append('<div class="card"><table class="list">')
        if not pulls:
            parts.append('<tr><td class="empty">No pull requests.</td></tr>')
        for p in pulls:
            labels = "".join(label_pill(x) for x in p.get("labels", []))
            sts = "".join('<span class="dot %s" title="%s" style="display:inline-block;margin-right:4px"></span>'
                          % (esc(s.get("state")), esc("%s: %s" % (s.get("context"), s.get("state"))))
                          for s in p.get("statuses", []))
            ncom = len(p.get("comments", []))
            parts.append(
                '<tr><td class="n">#%d</td><td><a href="/%s/pull/%d"><b>%s</b></a> %s<div class="sub">'
                "%s &larr; %s &middot; by %s &middot; %d comment%s</div></td><td style=\"width:90px;text-align:right\">%s</td></tr>"
                % (p["number"], esc(name), p["number"], esc(p.get("title")), labels,
                   esc(p.get("base")), esc(p.get("head")), esc(p.get("author")), ncom,
                   "" if ncom == 1 else "s", sts))
        parts.append("</table></div>")
        issues = sorted(r.get("issues", {}).values(), key=lambda i: i["number"])
        if issues:
            parts.append('<div class="meta">Issues: %s</div>' % " &middot; ".join(
                "#%d %s" % (i["number"], esc(i.get("title"))) for i in issues))
    return _page("nightshift forge", "", "".join(parts))


_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _code_html(text: str) -> str:
    """Escape a diff line body, making tabs and trailing whitespace visible."""
    stripped = text.rstrip(" \t")
    trail = text[len(stripped):]
    out = esc(stripped).replace("\t", '<span class="tab">&rarr;   </span>')
    if trail:
        out += '<span class="ws" title="trailing whitespace">%s</span>' % esc(trail).replace("\t", "&rarr;   ")
    return out


_MD_BOLD = re.compile(r"\*\*(.+?)\*\*")
_MD_CODE = re.compile(r"`([^`]+)`")
_MD_ITAL = re.compile(r"(?<![\w*])_(\S(?:.*?\S)?)_(?![\w*])")


def md_html(text) -> str:
    """A tiny, safe Markdown subset for comments: the text is HTML-escaped FIRST,
    then headings, bullet lists, **bold**, `code` and _italic_ are applied to the
    escaped text, so no markup from the comment itself can survive."""
    out, in_list = [], False
    for line in esc(text).split("\n"):
        inline = _MD_ITAL.sub(r"<i>\1</i>", _MD_BOLD.sub(r"<b>\1</b>", _MD_CODE.sub(r"<code>\1</code>", line)))
        if line.startswith("- "):
            if not in_list:
                out.append('<ul class="md">')
                in_list = True
            out.append("<li>%s</li>" % inline[2:])
            continue
        if in_list:
            out.append("</ul>")
            in_list = False
        if line.startswith("## "):
            out.append('<div class="mdh">%s</div>' % inline[3:])
        elif line.strip():
            out.append("<div>%s</div>" % inline)
        else:
            out.append('<div class="gap"></div>')
    if in_list:
        out.append("</ul>")
    return "".join(out)


def _comment_html(c) -> str:
    return ('<div class="lc"><div class="who"><b>%s</b> &middot; %s</div><div class="text md">%s</div></div>'
            % (esc(c.get("author")), esc(c.get("created")), md_html(c.get("body"))))


def render_diff(diff: bytes, line_comments: list) -> str:
    """Render a unified diff with line comments placed under (path, new-line)."""
    text = diff.decode("utf-8", errors="replace")
    by_loc = {}
    for c in line_comments:
        by_loc.setdefault((c.get("path"), c.get("line")), []).append(c)
    placed = set()
    files = []  # (path, [html lines])
    cur_path, cur = None, None
    new_no = None
    old_path = None

    def flush():
        if cur is not None:
            files.append((cur_path, cur))

    for raw in text.split("\n"):
        line = raw
        if line.startswith("diff --git "):
            flush()
            m = re.match(r"^diff --git a/(.*) b/(.*)$", line)
            cur_path = m.group(2) if m else line[11:]
            cur = []
            new_no = None
            continue
        if cur is None:
            if not line:
                continue
            cur_path, cur = "(diff)", []
        if new_no is None and line.startswith("--- "):
            old_path = line[4:]
            continue
        if new_no is None and line.startswith("+++ "):
            p = line[4:]
            if p.startswith("b/"):
                cur_path = p[2:]
            elif p == "/dev/null" and old_path and old_path.startswith("a/"):
                cur_path = old_path[2:]
            continue
        m = _HUNK_RE.match(line)
        if m:
            new_no = int(m.group(2))
            cur.append('<div class="ln hunk"><span class="no"></span><span class="code">%s</span></div>' % esc(line))
            continue
        if new_no is None:
            if line:
                cur.append('<div class="ln meta-l"><span class="no"></span><span class="code">%s</span></div>' % esc(line))
            continue
        if line.startswith("+"):
            cur.append('<div class="ln add"><span class="no">%d</span><span class="code">+%s</span></div>'
                       % (new_no, _code_html(line[1:])))
            loc_line = new_no
            new_no += 1
        elif line.startswith("-"):
            cur.append('<div class="ln del"><span class="no"></span><span class="code">-%s</span></div>'
                       % _code_html(line[1:]))
            continue
        elif line.startswith(" "):
            cur.append('<div class="ln"><span class="no">%d</span><span class="code"> %s</span></div>'
                       % (new_no, _code_html(line[1:])))
            loc_line = new_no
            new_no += 1
        elif line.startswith("\\"):
            cur.append('<div class="ln meta-l"><span class="no"></span><span class="code">%s</span></div>' % esc(line))
            continue
        else:
            continue
        key = (cur_path, loc_line)
        if key in by_loc:
            placed.add(key)
            cur.extend(_comment_html(c) for c in by_loc[key])
    flush()

    parts = []
    for path, lines in files:
        stray = [c for (p, ln), cs in by_loc.items() if p == path and (p, ln) not in placed for c in cs]
        for c in stray:
            placed.add((c.get("path"), c.get("line")))
        parts.append('<div class="card"><div class="hd"><b>%s</b></div><div class="diff">%s%s</div></div>'
                     % (esc(path), "".join(lines),
                        "".join('<div class="who" style="margin:6px 14px;color:var(--muted)">line %s</div>%s'
                                % (esc(c.get("line")), _comment_html(c)) for c in stray)))
    leftovers = [c for key, cs in by_loc.items() if key not in placed for c in cs]
    if leftovers:
        parts.append('<div class="card"><div class="hd"><b>Comments on files outside the diff</b></div><div class="bd">%s</div></div>'
                     % "".join('<div class="meta">%s:%s</div>%s' % (esc(c.get("path")), esc(c.get("line")), _comment_html(c))
                               for c in leftovers))
    if not files:
        parts.append('<p class="empty">Empty diff.</p>')
    return "".join(parts)


def render_pr(repo: str, pr: dict, diff: bytes, head_sha=None, base_sha=None, issue=None) -> str:
    n = pr["number"]
    labels = "".join(label_pill(x) for x in pr.get("labels", [])) or '<span class="empty">no labels</span>'
    body = []
    body.append('<h1>%s <span class="num">#%d</span></h1>' % (esc(pr.get("title")), n))
    body.append('<div class="meta"><span class="state">%s</span><b>%s</b> wants to merge <code>%s</code> into <code>%s</code>'
                ' &middot; head <span class="sha">%s</span> &middot; opened %s</div>'
                % (esc(pr.get("state", "open")), esc(pr.get("author")), esc(pr.get("head")), esc(pr.get("base")),
                   esc((head_sha or "?")[:10]), esc(pr.get("created"))))
    body.append("<div>%s</div>" % labels)

    body.append('<div class="card"><div class="hd"><b>%s</b> opened this pull request</div><div class="bd">'
                '<pre class="text">%s</pre></div></div>' % (esc(pr.get("author")), esc(pr.get("body")) or '<span class="empty">No description.</span>'))
    if pr.get("linked_issue") is not None:
        title = issue.get("title") if issue else "(missing)"
        body.append('<div class="meta">Linked issue: <b>#%s</b> %s</div>' % (esc(pr.get("linked_issue")), esc(title)))

    body.append("<h2>Checks</h2>")
    sts = pr.get("statuses", [])
    if sts:
        body.append('<div class="card statuses">%s</div>' % "".join(
            '<div class="st"><span class="dot %s"></span><span class="ctx">%s</span><span>%s</span>'
            '<span class="desc">%s</span></div>'
            % (esc(s.get("state")), esc(s.get("context")), esc(s.get("state")), esc(s.get("description")))
            for s in sts))
    else:
        body.append('<p class="empty">No checks reported yet.</p>')

    comments = pr.get("comments", [])
    general = [c for c in comments if not c.get("path")]
    line_c = [c for c in comments if c.get("path")]
    body.append("<h2>Conversation (%d)</h2>" % len(general))
    if general:
        for c in general:
            body.append('<div class="card"><div class="hd"><b>%s</b> commented &middot; %s</div>'
                        '<div class="bd md">%s</div></div>'
                        % (esc(c.get("author")), esc(c.get("created")), md_html(c.get("body"))))
    else:
        body.append('<p class="empty">No comments yet.</p>')

    body.append("<h2>Files changed</h2>")
    body.append(render_diff(diff or b"", line_c))
    body.append('<footer>base <span class="sha">%s</span> &middot; head <span class="sha">%s</span></footer>'
                % (esc(base_sha or "?"), esc(head_sha or "?")))
    crumbs = "/ %s / pull / %d" % (esc(repo), n)
    return _page("%s #%d - %s" % (repo, n, pr.get("title", "")), crumbs, "".join(body))


def render_not_found(path) -> str:
    return _page("not found", "", '<h1>Not found</h1><p class="meta">%s</p>' % esc(path))
