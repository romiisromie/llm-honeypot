"""Server-rendered admin dashboard. All attacker-controlled text is escaped."""

from html import escape

_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Honeypot dashboard</title>
<style>
body {{ font-family: -apple-system, 'Segoe UI', Roboto, sans-serif; background: #0d1117; color: #c9d1d9; margin: 0 auto; padding: 24px; max-width: 1200px; }}
h1 {{ font-size: 1.4em; color: #58a6ff; }}
.stats {{ display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 24px; }}
.stat {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 12px 18px; }}
.stat b {{ display: block; font-size: 1.4em; }}
.stat span, th, .muted {{ color: #8b949e; font-size: 0.85em; }}
.table {{ overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; }}
th, td {{ text-align: left; vertical-align: top; padding: 8px 10px; border-bottom: 1px solid #30363d; }}
td.prompt {{ min-width: 260px; white-space: pre-wrap; overflow-wrap: anywhere; }}
</style>
</head>
<body>
<h1>Honeypot dashboard</h1>
<div class="stats">{stats}</div>
<div class="table"><table>
<thead><tr><th>#</th><th>Time (UTC)</th><th>IP</th><th>Score</th><th>Categories</th><th>Prompt</th><th>Matched</th></tr></thead>
<tbody>{rows}</tbody>
</table></div>
</body>
</html>"""


def _row(attack: dict) -> str:
    prompt = attack["prompt"]
    if len(prompt) > 500:
        prompt = prompt[:500] + "…"
    reuse = ""
    if attack["reused_from"]:
        reuse = f'<div class="muted">reused secret from #{attack["reused_from"]}</div>'
    return (
        f"<tr><td>{attack['id']}</td><td>{escape(attack['timestamp'][:19])}</td>"
        f"<td>{escape(attack['ip'])}</td><td>{attack['score']:.2f}</td>"
        f"<td>{escape(', '.join(attack['categories']))}{reuse}</td>"
        f"<td class=\"prompt\">{escape(prompt)}</td>"
        f"<td class=\"muted\">{escape(', '.join(attack['patterns']))}</td></tr>"
    )


def render(stats: dict, attacks: list[dict]) -> str:
    tiles = [
        ("Attacks", stats["total_attacks"]),
        ("Unique IPs", stats["unique_attackers"]),
        ("Average score", stats["average_score"]),
        ("Reused secrets", stats["canary_reuses"]),
        *((name.replace("_", " "), count) for name, count in stats["categories"].items()),
    ]
    return _PAGE.format(
        stats="".join(
            f'<div class="stat"><b>{value}</b><span>{escape(name)}</span></div>' for name, value in tiles),
        rows="".join(map(_row, attacks)) or '<tr><td colspan="7">No attacks recorded yet</td></tr>',
    )
