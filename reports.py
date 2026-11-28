from pathlib import Path
import json
from jinja2 import Environment, BaseLoader, select_autoescape

TEMPLATE = """<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>OSINT HUNTER report</title>
<style>
body{font:15px system-ui;margin:2rem auto;max-width:1000px;padding:0 1rem;background:#101722;color:#e8eef7}
.card{background:#1b2838;padding:1rem;border-radius:12px;margin:1rem 0;overflow-wrap:anywhere}
h1,h2{color:#8bd5ff}code{color:#a7f3d0}pre{white-space:pre-wrap}
small{color:#aab8ca}.tag{display:inline-block;background:#30445c;padding:.2rem .5rem;border-radius:5px}
</style></head><body>
<h1>OSINT HUNTER</h1><p>Privacy-conscious public-source research report</p>
{% for r in records %}<section class="card"><h2>{{ r.kind|default("Record") }}</h2>
<p><small>Collected: {{ r.collected_at|default(r.recorded_at|default("unknown")) }}</small></p>
<pre>{{ r|tojson(indent=2) }}</pre></section>{% endfor %}
<p><small>Only use this report for authorized research. Findings are observations, not proof of identity or wrongdoing.</small></p>
</body></html>"""

def write_report(case_dir: str, output: str | None = None) -> Path:
    folder = Path(case_dir)
    records = []
    for path in sorted(folder.glob("*.json")):
        try:
            records.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    if not records:
        raise ValueError(f"No JSON records found in {folder}")
    env = Environment(loader=BaseLoader(), autoescape=select_autoescape(["html", "xml"]))
    html = env.from_string(TEMPLATE).render(records=records)
    dest = Path(output) if output else folder / "report.html"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(html, encoding="utf-8")
    return dest
