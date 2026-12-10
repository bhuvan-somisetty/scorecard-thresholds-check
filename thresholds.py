"""Thresholds sensitivity check for the BEAR inherited-risk study.

Question 2 of the study: how often do well-scored projects depend on weak
packages? The answer depends on what "weak" means. This script answers the
question under many definitions on the same sample (every overall-score
cut-off, every single Scorecard check, known OSV vulnerabilities), per
ecosystem, and measures how much the definitions agree on which
dependencies are weak.

Data sources (all public, no login):
  deps.dev v3      dependency graphs and source-repo links
  Scorecard API    OpenSSF Scorecard results per GitHub repo
  OSV              known vulnerabilities per package version

Usage: python thresholds.py            (writes data/, results.md and docs/)
"""

import csv
import hashlib
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
# Cache lives outside OneDrive: OneDrive sync locks files mid-write.
CACHE = os.environ.get("BEAR_CACHE", os.path.join(os.environ.get("LOCALAPPDATA", HERE), "bear-thresholds-cache"))
os.makedirs(CACHE, exist_ok=True)

# Roots: the 50 most depended-on packages in npm, PyPI and crates.io, taken from
# the scorecard-check-map sample (ecosyste.ms dependent_packages_count). Go is
# left out because deps.dev has no dependency graphs for Go modules.
SYSTEM = {"npm": "NPM", "PyPI": "PYPI", "crates.io": "CARGO"}
OSV_ECOSYSTEM = {"PYPI": "PyPI", "NPM": "npm", "CARGO": "crates.io"}
WELL_SCORED = 7.0  # a root counts as "well-scored" at or above this overall score
LOW = 5            # a single check is low at 0-4, the same cut as scorecard-check-map


def load_roots():
    roots = defaultdict(list)
    with open(os.path.join(HERE, "data", "sample-roots.csv"), encoding="utf-8") as f:
        for r in csv.DictReader(f):
            roots[SYSTEM[r["ecosystem"]]].append(r["package"])
    return roots


_MEM = {}
_IO = threading.Lock()


def get_json(url, data=None):
    raw = url + (json.dumps(data, sort_keys=True) if data else "")
    path = os.path.join(CACHE, hashlib.sha256(raw.encode()).hexdigest() + ".json")
    if path in _MEM:
        return _MEM[path]
    with _IO:
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    _MEM[path] = json.load(f)
                    return _MEM[path]
            except (json.JSONDecodeError, OSError):
                pass
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json",
                                                          "User-Agent": "bear-thresholds-check"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                out = json.load(r)
            break
        except urllib.error.HTTPError as e:
            if e.code == 404:
                out = None
                break
            time.sleep(2 * (attempt + 1))
        except (urllib.error.URLError, TimeoutError):
            time.sleep(2 * (attempt + 1))
    else:
        return None
    _MEM[path] = out
    with _IO:
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(out, f)
        except OSError:
            pass  # cache is best effort
    return out


def q(s):
    return urllib.parse.quote(s, safe="")


def pick_version(system, name):
    """Newest stable release that deps.dev has a dependency graph for.

    deps.dev resolves graphs some time after a release, so the very newest
    version often has none yet. Pre-releases are skipped.
    """
    pkg = get_json(f"https://api.deps.dev/v3/systems/{system}/packages/{q(name)}")
    versions = [v for v in (pkg or {}).get("versions", [])
                if not re.search(r"(a|b|rc|dev|alpha|beta|canary|next|-)\d*", v["versionKey"]["version"].split("+")[0].lower().lstrip("0123456789."))
                and not v.get("isDeprecated")]
    versions.sort(key=lambda v: v.get("publishedAt", ""), reverse=True)
    for v in versions[:60]:
        ver = v["versionKey"]["version"]
        g = get_json(f"https://api.deps.dev/v3/systems/{system}/packages/{q(name)}/versions/{q(ver)}:dependencies")
        if g and g.get("nodes"):
            return ver
    return None


def dependencies(system, name, version):
    g = get_json(f"https://api.deps.dev/v3/systems/{system}/packages/{q(name)}/versions/{q(version)}:dependencies")
    nodes = []
    for n in (g or {}).get("nodes", []):
        if n.get("relation") in ("DIRECT", "INDIRECT"):
            vk = n["versionKey"]
            nodes.append((vk["name"], vk["version"], n["relation"]))
    return nodes


def source_repo(system, name, version):
    v = get_json(f"https://api.deps.dev/v3/systems/{system}/packages/{q(name)}/versions/{q(version)}")
    for link in (v or {}).get("links", []):
        if link.get("label") == "SOURCE_REPO":
            m = re.search(r"github\.com[/:]([^/\s]+)/([^/\s#?]+)", link.get("url", ""))
            if m:
                return f"github.com/{m.group(1)}/{m.group(2).removesuffix('.git')}".lower()
    return None


def scorecard(repo):
    if not repo:
        return None
    sc = get_json(f"https://api.securityscorecards.dev/projects/{repo}")
    if not sc or "score" not in sc:
        return None
    return {"score": sc["score"], "date": sc.get("date"),
            "checks": {c["name"]: c["score"] for c in sc.get("checks", [])}}


def vulns(system, pairs):
    """OSV querybatch; returns {(name, version): [ids]}."""
    out = {}
    for i in range(0, len(pairs), 500):
        chunk = pairs[i:i + 500]
        body = {"queries": [{"package": {"name": n, "ecosystem": OSV_ECOSYSTEM[system]}, "version": v}
                            for n, v in chunk]}
        res = get_json("https://api.osv.dev/v1/querybatch", body) or {}
        for (n, v), r in zip(chunk, res.get("results", [])):
            out[(n, v)] = [x["id"] for x in r.get("vulns", [])]
    return out


def collect():
    rows_roots, rows_deps = [], []
    for system, names in load_roots().items():
        for name in names:
            ver = pick_version(system, name)
            if not ver:
                print(f"skip {system}/{name}: no version with a dependency graph", file=sys.stderr)
                continue
            deps = dependencies(system, name, ver)
            root_repo = source_repo(system, name, ver)
            rows_roots.append({"system": system, "name": name, "version": ver, "repo": root_repo,
                               "scorecard": scorecard(root_repo), "deps": deps})
            print(f"{system}/{name}@{ver}: {len(deps)} deps", file=sys.stderr)

    # unique dependency versions per system
    uniq = defaultdict(set)
    for r in rows_roots:
        for n, v, _ in r["deps"]:
            uniq[r["system"]].add((n, v))

    info = {}
    with ThreadPoolExecutor(max_workers=12) as ex:
        for system, pairs in uniq.items():
            pairs = sorted(pairs)
            repos = list(ex.map(lambda p: source_repo(system, *p), pairs))
            cards = list(ex.map(scorecard, repos))
            vv = vulns(system, pairs)
            for p, repo, card in zip(pairs, repos, cards):
                info[(system, *p)] = {"repo": repo, "scorecard": card, "vulns": vv.get(p, [])}
    checks = sorted({c for d in info.values() if d["scorecard"] for c in d["scorecard"]["checks"]})
    for r in rows_roots:
        for n, v, rel in r["deps"]:
            d = info[(r["system"], n, v)]
            sc = d["scorecard"] or {"score": "", "checks": {}}
            row = {"root": f"{r['system']}/{r['name']}", "system": r["system"], "name": n,
                   "version": v, "relation": rel, "repo": d["repo"] or "", "score": sc["score"]}
            row.update({c: sc["checks"].get(c, "") for c in checks})
            row["vulns"] = " ".join(d["vulns"])
            rows_deps.append(row)
    return rows_roots, rows_deps, info, checks


# Each definition says when a dependency counts as weak. None means "no data".
def make_defs(checks):
    def overall(t):
        return lambda d: None if not d["scorecard"] else d["scorecard"]["score"] < t

    def check(name):
        def f(d):
            if not d["scorecard"]:
                return None
            s = d["scorecard"]["checks"].get(name)
            return None if s is None or s < 0 else s < LOW
        return f

    known_vuln = lambda d: bool(d["vulns"])
    defs = [("overall", f"Overall score < {t}", overall(t)) for t in range(1, 10)]
    defs += [("check", f"{c} low (0-4)", check(c)) for c in checks]
    defs.append(("osv", "Known OSV vulnerability in the used version", known_vuln))
    defs.append(("combined", "Overall < 4 OR known OSV vulnerability",
                 lambda d: (overall(4)(d) is True) or known_vuln(d) or (None if not d["scorecard"] else False)))
    return defs


def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0
    p = k / n
    den = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / den
    half = z * ((p * (1 - p) + z * z / (4 * n)) / n) ** 0.5 / den
    return max(0.0, mid - half), min(1.0, mid + half)


def jaccard(a, b):
    return len(a & b) / len(a | b) if a | b else 1.0


def evaluate(rows_roots, info, checks):
    """One row per definition and ecosystem, plus the set of weak packages each definition flags."""
    well = [r for r in rows_roots if r["scorecard"] and r["scorecard"]["score"] >= WELL_SCORED]
    systems = sorted({r["system"] for r in well})
    results, flagged = [], {}
    for kind, label, f in make_defs(checks):
        flagged[label] = set()
        for system in systems + ["ALL"]:
            roots = [r for r in well if system in ("ALL", r["system"])]
            hit = 0
            for r in roots:
                weak = {f"{r['system']}/{n}" for n, v, _ in r["deps"] if f(info[(r["system"], n, v)])}
                hit += bool(weak)
                flagged[label] |= weak
            lo, hi = wilson(hit, len(roots))
            results.append({"definition": label, "kind": kind, "ecosystem": system,
                            "well_scored_roots": len(roots), "roots_with_weak_dependency": hit,
                            "share": round(hit / len(roots), 3) if roots else 0,
                            "ci_low": round(lo, 3), "ci_high": round(hi, 3)})
    return well, results, flagged


def analyse(rows_roots, info, checks, well, results, flagged):
    lines = []
    total_deps = sum(len(r["deps"]) for r in rows_roots)
    uniq = {(r["system"], n, v) for r in rows_roots for n, v, _ in r["deps"]}
    with_card = Counter(s for s, n, v in uniq if info[(s, n, v)]["scorecard"])
    per_system = Counter(s for s, n, v in uniq)
    roots_by = Counter(r["system"] for r in rows_roots)
    well_by = Counter(r["system"] for r in well)
    lines.append(f"- Roots: {len(rows_roots)} ({', '.join(f'{k} {n}' for k, n in sorted(roots_by.items()))}); "
                 f"well-scored (overall >= {WELL_SCORED:g}): {len(well)} "
                 f"({', '.join(f'{k} {n}' for k, n in sorted(well_by.items()))})")
    lines.append(f"- Dependency versions (direct + transitive): {total_deps} counted per root, {len(uniq)} unique")
    lines.append("- Unique dependency versions with a Scorecard result: " +
                 ", ".join(f"{s} {with_card[s]} of {per_system[s]} ({100 * with_card[s] / per_system[s]:.0f}%)"
                           for s in sorted(per_system)))
    lines.append("")
    systems = sorted(well_by)
    by = {(r["definition"], r["ecosystem"]): r for r in results}
    lines.append("Share of well-scored roots with at least one weak dependency (95% Wilson interval):")
    lines.append("")
    lines.append("| Definition | " + " | ".join(systems) + " | All |")
    lines.append("|---" * (len(systems) + 2) + "|")
    for label in dict.fromkeys(r["definition"] for r in results):
        cells = []
        for s in systems + ["ALL"]:
            r = by[(label, s)]
            cells.append(f"{100 * r['share']:.0f}% ({100 * r['ci_low']:.0f}-{100 * r['ci_high']:.0f})"
                         if r["well_scored_roots"] else "-")
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    lines.append("")
    scored = [d for d in (info[k] for k in uniq) if d["scorecard"]]
    lines.append("Data per check: unique dependency versions with a Scorecard result that include the check "
                 "(a missing or -1 check counts as no data, never as weak):")
    lines.append("")
    lines.append("| Check | With data |")
    lines.append("|---|---|")
    for c in checks:
        have = sum(1 for d in scored if d["scorecard"]["checks"].get(c) is not None and d["scorecard"]["checks"][c] >= 0)
        lines.append(f"| {c} | {have} of {len(scored)} ({100 * have / max(len(scored), 1):.0f}%) |")
    lines.append("")
    base = "Overall score < 4"
    lines.append(f'Agreement with "{base}": Jaccard overlap of the weak packages each definition flags '
                 "(1 = the same packages, 0 = no overlap):")
    lines.append("")
    lines.append("| Definition | Weak packages flagged | Overlap with overall < 4 |")
    lines.append("|---|---|---|")
    for label, pk in flagged.items():
        if label != base:
            lines.append(f"| {label} | {len(pk)} | {jaccard(pk, flagged[base]):.2f} |")
    return "\n".join(lines)


def charts(results):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    os.makedirs(os.path.join(HERE, "docs"), exist_ok=True)
    systems = sorted({r["ecosystem"] for r in results} - {"ALL"})
    colors = {"NPM": "#C8191F", "PYPI": "#3B6EA8", "CARGO": "#B07A2A", "ALL": "#222222"}
    names = {"NPM": "npm", "PYPI": "PyPI", "CARGO": "crates.io", "ALL": "All"}

    fig, ax = plt.subplots(figsize=(8, 4.5))
    for s in systems + ["ALL"]:
        rows = [r for r in results if r["kind"] == "overall" and r["ecosystem"] == s and r["well_scored_roots"]]
        if not rows:
            continue
        t = [int(r["definition"].rsplit(" ", 1)[1]) for r in rows]
        ax.plot(t, [100 * r["share"] for r in rows], marker="o", color=colors[s],
                linewidth=2.6 if s == "ALL" else 1.6, label=names[s])
        if s == "ALL":
            ax.fill_between(t, [100 * r["ci_low"] for r in rows], [100 * r["ci_high"] for r in rows],
                            color=colors[s], alpha=0.08)
    ax.set_xlabel("A dependency is weak below this overall Scorecard score")
    ax.set_ylabel("Well-scored roots with a weak dependency (%)")
    ax.set_title("The answer to question 2 moves with the threshold")
    ax.set_ylim(0, 100)
    ax.grid(alpha=0.25)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(os.path.join(HERE, "docs", "overall-thresholds.png"), dpi=160)
    plt.close(fig)

    rows = sorted([r for r in results if r["kind"] in ("check", "osv") and r["ecosystem"] == "ALL"],
                  key=lambda r: r["share"])
    label = lambda r: ("Known OSV vulnerability" if r["kind"] == "osv"
                       else r["definition"].replace(" low (0-4)", ""))
    fig, ax = plt.subplots(figsize=(8, 0.32 * len(rows) + 1.2))
    ax.barh([label(r) for r in rows], [100 * r["share"] for r in rows], color="#C8191F")
    ax.set_xlabel("Well-scored roots with a weak dependency (%)")
    ax.set_title("Same question, one Scorecard check at a time")
    ax.set_xlim(0, 100)
    ax.grid(axis="x", alpha=0.25)
    fig.tight_layout()
    fig.savefig(os.path.join(HERE, "docs", "single-checks.png"), dpi=160)
    plt.close(fig)

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Scorecard thresholds check</title>
<meta name="description" content="How much the definition of a weak dependency changes inherited supply chain risk results, across npm, PyPI and crates.io.">
<style>
:root{{--bg:#fbfaf7;--ink:#1b1b1b;--muted:#5d5a55;--line:#e4e0d8;--accent:#c8191f;--card:#ffffff}}
@media (prefers-color-scheme:dark){{:root{{--bg:#111113;--ink:#efeae2;--muted:#a39c93;--line:#2a2a2f;--accent:#e5242a;--card:#18181b}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif}}
main{{max-width:960px;margin:0 auto;padding:40px 16px 64px}}h1{{font:600 2rem/1.2 Georgia,serif;margin:0 0 8px}}
h2{{font:600 1.3rem Georgia,serif;margin:40px 0 12px;border-bottom:1px solid var(--line);padding-bottom:6px}}
.lead{{color:var(--muted);max-width:60ch}}.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:24px 0}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}}.num{{font:300 2.2rem system-ui;color:var(--accent)}}
.card p{{margin:4px 0 0;color:var(--muted);font-size:.92rem}}img{{max-width:100%;height:auto;border:1px solid var(--line);border-radius:10px;background:#fff}}
.wrap{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;font-size:.9rem}}th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);white-space:nowrap}}
th{{position:sticky;top:0;background:var(--bg)}}a{{color:var(--accent)}}footer{{margin-top:40px;color:var(--muted);font-size:.85rem}}
</style>
</head>
<body><main>
<h1>Scorecard thresholds check</h1>
<p class="lead">How often do well-scored open source projects depend on weak packages? The answer depends on what "weak" means.
This check answers the same question under {n_defs} definitions on one sample, for the OpenSSF BEAR study on inherited supply chain risk.</p>
<div class="cards">
<div class="card"><div class="num">{n_roots}</div><p>roots in npm, PyPI and crates.io ({n_well} well-scored, overall 7 or higher)</p></div>
<div class="card"><div class="num">{n_deps}</div><p>unique dependency versions, direct and transitive</p></div>
<div class="card"><div class="num">{lo}% to {hi}%</div><p>well-scored roots with a weak dependency, depending only on the overall-score cut-off</p></div>
</div>
<h2>Overall score cut-off</h2>
<img src="overall-thresholds.png" alt="Share of well-scored roots with a weak dependency for each overall Scorecard cut-off, per ecosystem">
<h2>One check at a time</h2>
<img src="single-checks.png" alt="Share of well-scored roots with a weak dependency when weak means one Scorecard check is low">
<h2>All results</h2>
<p class="lead">Share of well-scored roots with at least one weak dependency, with the 95% Wilson interval. Download:
<a href="https://github.com/bhuvan-somisetty/scorecard-thresholds-check/blob/main/data/results.csv">results.csv</a>,
<a href="https://github.com/bhuvan-somisetty/scorecard-thresholds-check/blob/main/data/dependencies.csv">dependencies.csv</a>,
<a href="https://github.com/bhuvan-somisetty/scorecard-thresholds-check/blob/main/data/roots.csv">roots.csv</a>.</p>
<div class="wrap"><table><thead><tr><th>Definition</th>{heads}</tr></thead><tbody>
{rows}
</tbody></table></div>
<h2>Method and limits</h2>
<p class="lead">Roots are the 50 most depended-on packages per ecosystem. Dependencies come from deps.dev, scores from the public
Scorecard API, vulnerabilities from OSV for the exact version used. A dependency with no Scorecard result counts as no data, not as weak.
Go is left out because deps.dev has no dependency graphs for Go modules. Full method in the
<a href="https://github.com/bhuvan-somisetty/scorecard-thresholds-check">README</a>.</p>
<footer>Data collected {date}. Rerun <code>python thresholds.py</code> to rebuild every number, chart and this page.</footer>
</main></body></html>
"""


def write_page(rows_roots, well, results):
    systems = sorted({r["system"] for r in well})
    names = {"NPM": "npm", "PYPI": "PyPI", "CARGO": "crates.io", "ALL": "All"}
    by = {(r["definition"], r["ecosystem"]): r for r in results}
    body = []
    for label in dict.fromkeys(r["definition"] for r in results):
        cells = "".join(
            f"<td>{100 * by[(label, s)]['share']:.0f}% "
            f"({100 * by[(label, s)]['ci_low']:.0f}-{100 * by[(label, s)]['ci_high']:.0f})</td>"
            if by[(label, s)]["well_scored_roots"] else "<td>-</td>"
            for s in systems + ["ALL"])
        body.append(f"<tr><td>{label}</td>{cells}</tr>")
    shares = [r["share"] for r in results if r["ecosystem"] == "ALL" and r["kind"] == "overall" and r["share"] > 0]
    uniq = {(r["system"], n, v) for r in rows_roots for n, v, _ in r["deps"]}
    html = PAGE.format(
        n_defs=len({r["definition"] for r in results}), n_roots=len(rows_roots), n_well=len(well), n_deps=f"{len(uniq):,}",
        lo=round(100 * min(shares)), hi=round(100 * max(shares)),
        heads="".join(f"<th>{names[s]}</th>" for s in systems + ["ALL"]),
        rows="\n".join(body), date=time.strftime("%Y-%m-%d"))
    with open(os.path.join(HERE, "docs", "index.html"), "w", encoding="utf-8") as f:
        f.write(html)


def write_csv(path, rows, fields=None):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields or list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main():
    rows_roots, rows_deps, info, checks = collect()
    os.makedirs(os.path.join(HERE, "data"), exist_ok=True)
    write_csv(os.path.join(HERE, "data", "dependencies.csv"), rows_deps)
    write_csv(os.path.join(HERE, "data", "roots.csv"),
              [{"system": r["system"], "name": r["name"], "version": r["version"], "repo": r["repo"] or "",
                "score": (r["scorecard"] or {}).get("score", ""),
                "scorecard_date": (r["scorecard"] or {}).get("date", ""),
                "dependency_count": len(r["deps"])} for r in rows_roots])
    well, results, flagged = evaluate(rows_roots, info, checks)
    write_csv(os.path.join(HERE, "data", "results.csv"), results)
    report = analyse(rows_roots, info, checks, well, results, flagged)
    with open(os.path.join(HERE, "results.md"), "w", encoding="utf-8") as f:
        f.write("# Thresholds check: results\n\n" + report + "\n")
    charts(results)
    write_page(rows_roots, well, results)
    print(report)


if __name__ == "__main__":
    main()
