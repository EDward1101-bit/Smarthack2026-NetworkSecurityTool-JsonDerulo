"""FR-14: a one-page PDF report a user can send to their IT supplier.

Two steps, so the content can be tested without reading a PDF:

    data = report_data(scan, diff, lang)   # plain dict of strings, from history.get_scan()
    pdf  = render_pdf(data)                # bytes of a PDF file

Everything in it comes from the scan and the fixed rules (findings, score,
explanations.json). No AI. MAC addresses are already masked in the history.

Romanian letters (ă, î, ș, ț) need a Unicode font. We use one that is already
on the computer (Arial, Segoe UI, DejaVu, Liberation). If none is found, the
PDF still works with the built-in Helvetica font and plain letters (s, t, a).
"""
import ipaddress
import os
import unicodedata
from datetime import datetime

from fpdf import FPDF
from fpdf.enums import XPos, YPos
from fpdf.fonts import FontFace

from netchecks.explainer import load_fallback_explanations

LANGS = ("en", "ro")
SEVERITY_ORDER = ("high", "medium", "low", "info")
MAX_EVIDENCE = 60          # characters of "what the scan saw" per row
MAX_LISTED_CHANGES = 6     # fixed / new problems listed by name in "since last scan"
MAX_PROBLEM_ROWS = 20      # the report stays short (and fast) even for a huge scan;
MAX_DEVICE_ROWS = 15       # the rest is counted in an "and N more" line

TEXT = {
    "en": {
        "title": "Network safety report",
        "subtitle": "Made with NetCheck. You can send this page to the person who looks after your network.",
        "scan_file": "Scan file",
        "scanned_at": "Scanned on",
        "made_at": "Report made on",
        "score": "Network safety score",
        "out_of": "out of 100",
        "ratings": {
            "good": ("Good", "The network looks safe. Keep checking it from time to time."),
            "fair": ("Needs attention", "Some things should be fixed. Start with the step below."),
            "bad": ("At risk", "The network has serious problems. Fix the one below first."),
        },
        "summary": "{devices} {devices_word}, {problems} {problems_word}: {high} high, {medium} medium, "
                   "{low} low, {info} for information.",
        "words": {"devices": ("device", "devices"), "problems": ("problem", "problems")},
        "changes": "Since the last scan",
        "changes_line": "Compared with {file}: score {before} -> {after} ({delta}). "
                        "{fixed} problems fixed, {new} new problems, {new_devices} new devices.",
        "fixed": "Fixed",
        "new": "New",
        "more": "and {n} more",
        "fix_first": "Fix this first",
        "on_device": "On {device}",
        "port": "port {port}",
        "whole_device": "whole device",
        "nothing": "No problems were found. There is nothing to fix.",
        "problems": "All problems, most serious first",
        "col_risk": "Risk",
        "col_device": "Device",
        "col_port": "Port",
        "col_problem": "Problem",
        "col_evidence": "What the scan saw",
        "devices": "Devices on the network",
        "col_ip": "IP address",
        "col_type": "Type (best guess)",
        "col_maker": "Maker",
        "col_mac": "MAC (partly hidden)",
        "col_count": "Problems",
        "unknown_device": "Unknown device",
        "more_rows": "...and {n} more. The full list is in NetCheck and in findings.csv.",
        "severity": {"high": "High", "medium": "Medium", "low": "Low", "info": "Info"},
        "footer": "Findings and score come from fixed rules, not from AI. MAC addresses are partly hidden. "
                  "Score = 100 minus 20 per high, 10 per medium and 5 per low problem.",
        "page": "Page {n} of {total}",
        "types": {
            "router": "Router / Wi-Fi", "camera": "Camera", "printer": "Printer",
            "tv": "Smart TV / media", "smart_home": "Smart home", "nas": "File storage (NAS)",
            "windows_pc": "Windows computer", "computer": "Computer", "server": "Server",
            "phone": "Phone / tablet", "unknown": "Unknown",
        },
    },
    "ro": {
        "title": "Raport de siguranță a rețelei",
        "subtitle": "Făcut cu NetCheck. Poți trimite această pagină persoanei care se ocupă de rețeaua ta.",
        "scan_file": "Fișier de scanare",
        "scanned_at": "Scanat la",
        "made_at": "Raport făcut la",
        "score": "Scorul de siguranță al rețelei",
        "out_of": "din 100",
        "ratings": {
            "good": ("Bine", "Rețeaua pare sigură. Verific-o din când în când."),
            "fair": ("Necesită atenție", "Unele lucruri ar trebui rezolvate. Începe cu pasul de mai jos."),
            "bad": ("În pericol", "Rețeaua are probleme serioase. Rezolvă mai întâi problema de mai jos."),
        },
        "words": {"devices": ("dispozitiv", "dispozitive"), "problems": ("problemă", "probleme")},
        "summary": "{devices} {devices_word}, {problems} {problems_word}: {high} risc mare, {medium} risc mediu, "
                   "{low} risc mic, {info} informative.",
        "changes": "De la ultima scanare",
        "changes_line": "Față de {file}: scorul {before} -> {after} ({delta}). "
                        "{fixed} probleme rezolvate, {new} probleme noi, {new_devices} dispozitive noi.",
        "fixed": "Rezolvat",
        "new": "Nou",
        "more": "și încă {n}",
        "fix_first": "Rezolvă mai întâi asta",
        "on_device": "Pe {device}",
        "port": "portul {port}",
        "whole_device": "tot dispozitivul",
        "nothing": "Nu s-au găsit probleme. Nu este nimic de rezolvat.",
        "problems": "Toate problemele, cele mai grave primele",
        "col_risk": "Risc",
        "col_device": "Dispozitiv",
        "col_port": "Port",
        "col_problem": "Problemă",
        "col_evidence": "Ce a văzut scanarea",
        "devices": "Dispozitivele din rețea",
        "col_ip": "Adresă IP",
        "col_type": "Tip (estimare)",
        "col_maker": "Producător",
        "col_mac": "MAC (parțial ascuns)",
        "col_count": "Probleme",
        "unknown_device": "Dispozitiv necunoscut",
        "more_rows": "...și încă {n}. Lista completă este în NetCheck și în findings.csv.",
        "severity": {"high": "Mare", "medium": "Mediu", "low": "Mic", "info": "Info"},
        "footer": "Problemele și scorul vin din reguli fixe, nu din AI. Adresele MAC sunt parțial ascunse. "
                  "Scor = 100 minus 20 pentru risc mare, 10 pentru mediu și 5 pentru mic.",
        "page": "Pagina {n} din {total}",
        "types": {
            "router": "Router / Wi-Fi", "camera": "Cameră", "printer": "Imprimantă",
            "tv": "Televizor / media", "smart_home": "Casă inteligentă", "nas": "Stocare (NAS)",
            "windows_pc": "Calculator Windows", "computer": "Calculator", "server": "Server",
            "phone": "Telefon / tabletă", "unknown": "Necunoscut",
        },
    },
}

# Severity colours (fill, text). The label is always written too: colour is never the only signal.
SEVERITY_STYLE = {
    "high": ((253, 226, 226), (153, 27, 27)),
    "medium": ((254, 240, 199), (120, 72, 0)),
    "low": ((219, 234, 254), (30, 64, 175)),
    "info": ((235, 237, 240), (55, 65, 81)),
}
RATING_STYLE = {"good": (22, 101, 52), "fair": (146, 64, 14), "bad": (153, 27, 27)}
INK = (31, 41, 55)
MUTED = (88, 96, 110)
LINE = (209, 213, 219)


# ---------------------------------------------------------------- content

def _clean(text, limit=None):
    """Scan text is untrusted: keep printable characters only, cut long values."""
    text = "".join(ch for ch in str(text or "") if ch.isprintable()).strip()
    if limit and len(text) > limit:
        text = text[:limit - 1].rstrip() + "…"
    return text


def rating(score):
    if score >= 80:
        return "good"
    if score >= 50:
        return "fair"
    return "bad"


def _date(iso):
    """'2026-11-07T13:59:39Z' -> '2026-11-07 13:59 UTC'."""
    try:
        return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").strftime("%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError):
        return _clean(iso)


def _device_label(host, t):
    name = _clean(host.get("hostname") or host.get("vendor"), 40) or t["unknown_device"]
    return f"{name} ({host['ip']})"


def _points(f):
    return f.get("points", 0)


def report_data(scan, diff=None, lang="en", catalog=None, now=None):
    """Everything the report shows, as plain strings and lists.

    scan: history.get_scan(); diff: history.diff_with_previous() or None.
    Order of devices and problems is the same as on the web page: most risky first.
    """
    lang = lang if lang in LANGS else "en"
    t = TEXT[lang]
    catalog = catalog if catalog is not None else load_fallback_explanations()

    hosts = []
    for h in scan["hosts"]:
        findings = sorted(h["findings"], key=lambda f: (-_points(f), -1 if f["port"] is None else f["port"],
                                                       f["code"]))
        hosts.append(dict(h, findings=findings, risk=sum(_points(f) for f in findings)))
    hosts.sort(key=lambda h: (-h["risk"], -max((_points(f) for f in h["findings"]), default=0),
                              _ip_sort(h["ip"])))

    all_findings = [(h, f) for h in hosts for f in h["findings"]]
    all_findings.sort(key=lambda hf: (-_points(hf[1]), _ip_sort(hf[0]["ip"]),
                                      -1 if hf[1]["port"] is None else hf[1]["port"], hf[1]["code"]))
    counts = {s: sum(1 for _, f in all_findings if f["severity"] == s) for s in SEVERITY_ORDER}

    def title(code):
        entry = catalog.get(code)
        return entry["title"][lang] if entry and "title" in entry else code

    problems = [{
        "severity": f["severity"],
        "severity_label": t["severity"].get(f["severity"], f["severity"]),
        "device": _device_label(h, t),
        "port": "-" if f["port"] is None else str(f["port"]),   # whole device: the problem name says so
        "problem": f"{title(f['code'])}\n{f['code']}",
        "evidence": _clean(f.get("evidence"), MAX_EVIDENCE),
    } for h, f in all_findings[:MAX_PROBLEM_ROWS]]

    fix_first = None
    if hosts and hosts[0]["risk"] > 0:
        h, f = hosts[0], hosts[0]["findings"][0]
        entry = catalog.get(f["code"], {})
        where = t["whole_device"] if f["port"] is None else t["port"].format(port=f["port"])
        fix_first = {
            "heading": f"{title(f['code'])}",
            "where": t["on_device"].format(device=_device_label(h, t)) + f", {where}",
            "description": entry.get("description", {}).get(lang, ""),
            "steps": list(entry.get("fixes", {}).get(lang, [])),
        }

    devices = [{
        "device": _clean(h.get("hostname") or h.get("vendor"), 40) or t["unknown_device"],
        "ip": h["ip"],
        "type": t["types"].get((h.get("device_type") or {}).get("type", "unknown"), t["types"]["unknown"]),
        "maker": _clean(h.get("vendor"), 30) or "-",
        "mac": h.get("mac_masked") or "-",
        "count": str(len(h["findings"])),
    } for h in hosts[:MAX_DEVICE_ROWS]]

    changes = None
    if diff:
        c, s = diff["counts"], diff["score"]
        delta = f"+{s['delta']}" if s["delta"] > 0 else str(s["delta"])

        def names(items):
            out = [f"{title(x['code'])}, {_clean(x.get('name'), 40) or x['ip']} ({x['ip']}"
                   + ("" if x["port"] is None else f", {t['port'].format(port=x['port'])}") + ")"
                   for x in items[:MAX_LISTED_CHANGES]]
            if len(items) > MAX_LISTED_CHANGES:
                out.append(t["more"].format(n=len(items) - MAX_LISTED_CHANGES))
            return out

        changes = {
            "line": t["changes_line"].format(
                file=_clean(diff["before"]["source_file"], 60), before=s["before"], after=s["after"],
                delta=delta, fixed=c["resolved_findings"], new=c["new_findings"],
                new_devices=c["new_devices"]),
            "fixed": names(diff["findings"]["resolved"]),
            "new": names(diff["findings"]["new"]),
        }

    key = rating(scan["score"])
    return {
        "lang": lang,
        "t": t,
        "file": _clean(scan["source_file"], 80),
        "scanned_at": _date(scan["scanned_at"]),
        "made_at": (now or datetime.now()).strftime("%Y-%m-%d %H:%M"),
        "score": scan["score"],
        "rating": key,
        "rating_label": t["ratings"][key][0],
        "rating_text": t["ratings"][key][1],
        "summary": t["summary"].format(
            devices=len(hosts), devices_word=t["words"]["devices"][len(hosts) != 1],
            problems=len(all_findings), problems_word=t["words"]["problems"][len(all_findings) != 1],
            **counts),
        "changes": changes,
        "fix_first": fix_first,
        "problems": problems,
        "problems_more": max(0, len(all_findings) - MAX_PROBLEM_ROWS),
        "devices": devices,
        "devices_more": max(0, len(hosts) - MAX_DEVICE_ROWS),
    }


def _ip_sort(ip):
    try:
        return (0, int(ipaddress.ip_address(ip)))
    except ValueError:
        return (1, ip or "")


# ---------------------------------------------------------------- fonts

def _font_candidates():
    windir = os.environ.get("WINDIR", r"C:\Windows")
    return [
        (os.path.join(windir, "Fonts", "arial.ttf"), os.path.join(windir, "Fonts", "arialbd.ttf")),
        (os.path.join(windir, "Fonts", "segoeui.ttf"), os.path.join(windir, "Fonts", "segoeuib.ttf")),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
         "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
        ("/usr/share/fonts/TTF/DejaVuSans.ttf", "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf"),
        ("/usr/share/fonts/dejavu/DejaVuSans.ttf", "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf"),
        ("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
         "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"),
        ("/System/Library/Fonts/Supplemental/Arial.ttf",
         "/System/Library/Fonts/Supplemental/Arial Bold.ttf"),
        ("/Library/Fonts/Arial.ttf", "/Library/Fonts/Arial Bold.ttf"),
    ]


def find_unicode_font(candidates=None):
    """(regular, bold) paths of a TrueType font with Romanian letters, or None."""
    for regular, bold in (candidates if candidates is not None else _font_candidates()):
        if os.path.isfile(regular) and os.path.isfile(bold):
            return regular, bold
    return None


_PLAIN = {"→": "->", "—": "-", "–": "-", "…": "...", "„": '"', "”": '"', "“": '"', "’": "'",
          "‘": "'", "•": "-", "·": "-"}


def _to_latin1(text):
    """For the built-in font: 'ș' -> 's', '→' -> '->'; anything else unknown -> '?'."""
    text = "".join(_PLAIN.get(ch, ch) for ch in text)
    text = "".join(ch for ch in unicodedata.normalize("NFKD", text) if not unicodedata.combining(ch))
    return text.encode("latin-1", "replace").decode("latin-1")


# ---------------------------------------------------------------- PDF

class _ReportPDF(FPDF):
    def __init__(self, font, footer_text, page_text):
        super().__init__(orientation="P", unit="mm", format="A4")
        self._family = "NetCheckSans" if font else "helvetica"
        self._unicode = bool(font)
        if font:
            self.add_font(self._family, "", font[0])
            self.add_font(self._family, "B", font[1])
        self._footer_text = footer_text
        self._page_text = page_text
        self.set_margins(15, 14, 15)
        self.set_auto_page_break(True, margin=20)
        self.alias_nb_pages()

    def txt(self, text):
        return text if self._unicode else _to_latin1(text)

    def multi_cell(self, *args, **kwargs):
        kwargs.setdefault("align", "L")   # left-aligned: justified text stretches the spaces
        return super().multi_cell(*args, **kwargs)

    def font(self, size, bold=False, color=INK):
        self.set_font(self._family, "B" if bold else "", size)
        self.set_text_color(*color)

    def footer(self):
        self.set_y(-16)
        self.set_draw_color(*LINE)
        self.line(15, self.get_y(), 195, self.get_y())
        self.font(7.5, color=MUTED)
        self.multi_cell(150, 3.6, self.txt(self._footer_text), new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.cell(0, 3.6, self.txt(self._page_text.format(n=self.page_no(), total="{nb}")), align="R")


def render_pdf(data, font="auto"):
    """The report as PDF bytes. font: "auto" (look for one), None (built-in), or (regular, bold)."""
    if font == "auto":
        font = find_unicode_font()
    t = data["t"]
    pdf = _ReportPDF(font, t["footer"], t["page"])
    pdf.set_title(pdf.txt(f"{t['title']} - {data['file']}"))
    pdf.set_author("NetCheck")
    pdf.set_creator("NetCheck")
    pdf.add_page()
    W = pdf.epw   # usable width (180 mm on A4)

    # --- title
    pdf.font(18, bold=True)
    pdf.cell(W, 9, pdf.txt(t["title"]), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.font(9, color=MUTED)
    pdf.multi_cell(W, 4.5, pdf.txt(t["subtitle"]), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(1)
    meta = (f"{t['scan_file']}: {data['file']}    {t['scanned_at']}: {data['scanned_at']}    "
            f"{t['made_at']}: {data['made_at']}")
    pdf.multi_cell(W, 4.5, pdf.txt(meta), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(3)

    # --- score box: number, label and sentence (colour is never the only signal)
    top = pdf.get_y()
    colour = RATING_STYLE[data["rating"]]
    pdf.set_xy(19, top + 3)
    pdf.font(8.5, color=MUTED)
    pdf.cell(50, 4, pdf.txt(t["score"]))
    pdf.set_xy(19, top + 8)
    pdf.font(24, bold=True, color=colour)
    pdf.cell(22, 12, str(data["score"]))
    pdf.font(10, color=MUTED)
    pdf.cell(25, 13, pdf.txt(t["out_of"]))
    pdf.set_xy(75, top + 4)
    pdf.font(13, bold=True, color=colour)
    pdf.cell(W - 64, 6, pdf.txt(data["rating_label"]), new_x=XPos.LEFT, new_y=YPos.NEXT)
    pdf.font(9.5)
    pdf.multi_cell(W - 64, 4.6, pdf.txt(data["rating_text"]), new_x=XPos.LEFT, new_y=YPos.NEXT)
    pdf.font(9, color=MUTED)
    pdf.multi_cell(W - 64, 4.4, pdf.txt(data["summary"]), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    # The border is drawn last, around whatever height the text took: wider
    # fonts (DejaVu on Linux / in Docker) wrap more lines than Arial.
    bottom = max(top + 24, pdf.get_y() + 3)
    pdf.set_draw_color(*colour)
    pdf.set_line_width(0.6)
    pdf.rect(15, top, W, bottom - top, round_corners=True, corner_radius=2)
    pdf.set_line_width(0.2)
    pdf.set_y(bottom + 4)

    def heading(text):
        pdf.font(12, bold=True)
        pdf.cell(W, 7, pdf.txt(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # --- since last scan (before/after proof)
    if data["changes"]:
        heading(t["changes"])
        pdf.font(9.5)
        pdf.multi_cell(W, 4.6, pdf.txt(data["changes"]["line"]), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        for label, items in ((t["fixed"], data["changes"]["fixed"]), (t["new"], data["changes"]["new"])):
            for item in items:
                pdf.set_x(18)
                pdf.font(9, bold=True)
                pdf.cell(pdf.get_string_width(pdf.txt(label)) + 2, 4.4, pdf.txt(label))
                pdf.font(9)
                pdf.multi_cell(W - 3 - pdf.get_string_width(pdf.txt(label)) - 2, 4.4, pdf.txt(item),
                               new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(2)

    # --- fix this first
    heading(t["fix_first"])
    ff = data["fix_first"]
    if ff:
        pdf.font(10.5, bold=True)
        pdf.multi_cell(W, 5, pdf.txt(ff["heading"]), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.font(9, color=MUTED)
        pdf.multi_cell(W, 4.4, pdf.txt(ff["where"]), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.font(9.5)
        pdf.multi_cell(W, 4.6, pdf.txt(ff["description"]), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(0.5)
        for n, step in enumerate(ff["steps"], 1):
            pdf.set_x(18)
            pdf.cell(6, 4.6, f"{n}.")
            pdf.multi_cell(W - 9, 4.6, pdf.txt(step), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    else:
        pdf.font(9.5)
        pdf.multi_cell(W, 4.6, pdf.txt(t["nothing"]), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(3)

    head_style = FontFace(emphasis="BOLD", color=INK, fill_color=(243, 244, 246))
    pdf.set_draw_color(*LINE)

    def more(n):
        if n:
            pdf.ln(1)
            pdf.font(8.5, color=MUTED)
            pdf.multi_cell(W, 4.3, pdf.txt(t["more_rows"].format(n=n)), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # --- all problems
    if data["problems"]:
        heading(t["problems"])
        pdf.font(8.5)
        with pdf.table(col_widths=(14, 40, 18, 62, 46), width=W, line_height=4.3,
                       text_align="LEFT", borders_layout="HORIZONTAL_LINES",
                       headings_style=head_style, padding=(1, 1.2)) as table:
            row = table.row()
            for col in ("col_risk", "col_device", "col_port", "col_problem", "col_evidence"):
                row.cell(pdf.txt(t[col]))
            for p in data["problems"]:
                fill, ink = SEVERITY_STYLE.get(p["severity"], SEVERITY_STYLE["info"])
                row = table.row()
                row.cell(pdf.txt(p["severity_label"]), style=FontFace(emphasis="BOLD", color=ink, fill_color=fill))
                row.cell(pdf.txt(p["device"]))
                row.cell(pdf.txt(p["port"]))
                row.cell(pdf.txt(p["problem"]))
                row.cell(pdf.txt(p["evidence"]))
        more(data["problems_more"])
        pdf.ln(3)

    # --- devices
    if data["devices"]:
        heading(t["devices"])
        pdf.font(8.5)
        with pdf.table(col_widths=(38, 26, 32, 30, 34, 20), width=W, line_height=4.3,
                       text_align="LEFT", borders_layout="HORIZONTAL_LINES",
                       headings_style=head_style, padding=(1, 1.2)) as table:
            row = table.row()
            for col in ("col_device", "col_ip", "col_type", "col_maker", "col_mac", "col_count"):
                row.cell(pdf.txt(t[col]))
            for d in data["devices"]:
                row = table.row()
                for key in ("device", "ip", "type", "maker", "mac", "count"):
                    row.cell(pdf.txt(d[key]))
        more(data["devices_more"])

    return bytes(pdf.output())


def report_filename(source_file, lang):
    """'V4_legacy.xml' -> 'netcheck-report-V4_legacy-en.pdf' (safe characters only)."""
    stem = os.path.splitext(os.path.basename(source_file or "scan"))[0]
    stem = "".join(ch if ch.isascii() and (ch.isalnum() or ch in "-_.") else "_" for ch in stem)[:60]
    return f"netcheck-report-{stem or 'scan'}-{lang if lang in LANGS else 'en'}.pdf"


def build_report(scan, diff=None, lang="en", font="auto"):
    """Shortcut: history scan (+ optional diff) -> PDF bytes."""
    return render_pdf(report_data(scan, diff, lang), font=font)
