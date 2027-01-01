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
import datetime
import hashlib
import http.client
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


SKIPPED = []
SITE_URL = "https://bhuvan-somisetty.github.io/scorecard-thresholds-check/"
REPO_URL = "https://github.com/bhuvan-somisetty/scorecard-thresholds-check"

_MEM = {}
_IO = threading.Lock()


_FAILED = object()


def _fetch(url, body):
    headers = {"Content-Type": "application/json", "User-Agent": "bear-thresholds-check"}
    if url.startswith("https://api.github.com/") and os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    req = urllib.request.Request(url, data=body, headers=headers)
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            time.sleep(2 * (attempt + 1))
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException):
            time.sleep(2 * (attempt + 1))  # dropped connections are retried, never cached
    return _FAILED


def get_json(url, data=None, tries_404=1):
    """Cached JSON request; a 404 gives None.

    With tries_404 > 1 every try adds a new query string, so the server's cache is skipped,
    and a 404 is asked again up to tries_404 times. A 404 on every try is not cached, so a
    rerun asks again.
    """
    raw = url + (json.dumps(data, sort_keys=True) if data else "")
    path = os.path.join(CACHE, hashlib.sha256(raw.encode()).hexdigest() + ".json")
    if path in _MEM:
        return _MEM[path]
    with _IO:
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    cached = json.load(f)
                if cached is not None or tries_404 == 1:
                    _MEM[path] = cached
                    return cached
            except (json.JSONDecodeError, OSError):
                pass
    body = json.dumps(data).encode() if data is not None else None
    for _ in range(tries_404):
        fresh = f"{url}{'&' if '?' in url else '?'}nocache={os.urandom(8).hex()}" if tries_404 > 1 else url
        out = _fetch(fresh, body)
        if out is not None:
            break
    if out is _FAILED or (out is None and tries_404 > 1):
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


def repo_links(system, name, version):
    """GitHub repos in a version's SOURCE_REPO links, in order and with their own casing."""
    v = get_json(f"https://api.deps.dev/v3/systems/{system}/packages/{q(name)}/versions/{q(version)}")
    out = []
    for link in (v or {}).get("links", []):
        if link.get("label") == "SOURCE_REPO":
            m = re.search(r"github\.com[/:]([^/\s]+)/([^/\s#?]+)", link.get("url", ""))
            if m:
                out.append(f"github.com/{m.group(1)}/{m.group(2).removesuffix('.git')}")
    return out


def source_repo(system, name, version):
    links = repo_links(system, name, version)
    return links[0].lower() if links else None


MAX_AGE_DAYS = 90  # same freshness rule as scorecard-check-map
STALE = set()  # repos whose latest Scorecard result is older than MAX_AGE_DAYS
# Scorecard results are aged against this day. Set BEAR_RUN_DATE to the day the cached data
# was collected, so a rerun on a warm cache keeps the same 90-day window.
RUN_DATE = datetime.date.fromisoformat(os.environ.get("BEAR_RUN_DATE") or datetime.date.today().isoformat())
# The Scorecard API sometimes answers 404 for a repo it has a result for, from its cache and
# on fresh requests too (ossf/scorecard-webapp#1087), so a repo only counts as unscored after
# this many 404s in a row.
SCORECARD_TRIES = 10


def canonical_name(repo):
    """The repo name with the casing Scorecard uses, taken from deps.dev (never its embedded score)."""
    proj = get_json(f"https://api.deps.dev/v3/projects/{q(repo)}")
    name = ((proj or {}).get("scorecard") or {}).get("repository", {}).get("name")
    return name if name and name.lower() == repo.lower() else repo


def scorecard(repo, today=None, note_stale=True):
    if not repo:
        return None
    # Repo keys are lowercase, but the Scorecard API matches names case-sensitively:
    # github.com/burntsushi/bstr finds nothing, and github.com/microsoft/tslib returns a result
    # from 2022 while github.com/Microsoft/tslib returns this month's. So ask with deps.dev's
    # casing first, and count results older than MAX_AGE_DAYS as no data.
    name = canonical_name(repo)
    sc = get_json(f"https://api.securityscorecards.dev/projects/{name}", tries_404=SCORECARD_TRIES)
    if (not sc or "score" not in sc) and name != repo:
        sc = get_json(f"https://api.securityscorecards.dev/projects/{repo}", tries_404=SCORECARD_TRIES)
    if not sc or "score" not in sc:
        return None
    day = (sc.get("date") or "")[:10]
    if day and ((today or RUN_DATE) - datetime.date.fromisoformat(day)).days > MAX_AGE_DAYS:
        if note_stale:
            STALE.add(repo)
        return None
    return {"score": sc["score"], "date": sc.get("date"),
            "checks": {c["name"]: c["score"] for c in sc.get("checks", [])}}


OLD_NAME_RELEASES = 12  # releases read per package when looking for a repo's old names
OLD_NAMES = {}  # repo -> the old name its Scorecard result was found under


def old_repo_names(system, name):
    """Repo names a package linked in earlier releases, from a spread of its releases."""
    pkg = get_json(f"https://api.deps.dev/v3/systems/{system}/packages/{q(name)}")
    versions = sorted((pkg or {}).get("versions", []), key=lambda v: v.get("publishedAt", ""))
    step = max(1, -(-len(versions) // OLD_NAME_RELEASES))
    names = {}
    for v in versions[::step]:
        for repo in repo_links(system, name, v["versionKey"]["version"]):
            names.setdefault(repo.lower(), repo)
    return list(names.values())


def github_name(repo):
    """Where GitHub sends this repo name now (it redirects renamed and moved repos)."""
    owner, name = repo.split("/")[1:3]
    gh = get_json(f"https://api.github.com/repos/{q(owner)}/{q(name)}")
    return f"github.com/{gh['full_name']}".lower() if gh and gh.get("full_name") else None


def scorecard_by_old_name(repo, packages):
    """A repo that moved can have its Scorecard result only under the old name
    (github.com/react/react has none, github.com/facebook/react has one). Try the names the
    packages linked in earlier releases, if GitHub redirects them to this repo."""
    for system, name in sorted(packages):
        for old in old_repo_names(system, name):
            if old.lower() != repo and github_name(old) == repo:
                card = scorecard(old, note_stale=False)
                if card:
                    OLD_NAMES[repo] = old
                    return card
    return None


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
                SKIPPED.append(f"{ {'NPM': 'npm', 'PYPI': 'PyPI', 'CARGO': 'crates.io'}[system]} {name}")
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
    fill_old_names(rows_roots, info)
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


def fill_old_names(rows_roots, info):
    """Look up repos with no Scorecard result (not ones with only an old result) under their old names."""
    missing = defaultdict(set)
    for r in rows_roots:
        if r["repo"] and not r["scorecard"] and r["repo"] not in STALE:
            missing[r["repo"]].add((r["system"], r["name"]))
    for (system, name, _), d in info.items():
        if d["repo"] and not d["scorecard"] and d["repo"] not in STALE:
            missing[d["repo"]].add((system, name))
    repos = sorted(missing)
    with ThreadPoolExecutor(max_workers=12) as ex:
        cards = dict(zip(repos, ex.map(lambda repo: scorecard_by_old_name(repo, missing[repo]), repos)))
    for r in rows_roots:
        if r["repo"] and not r["scorecard"]:
            r["scorecard"] = cards.get(r["repo"])
    for d in info.values():
        if d["repo"] and not d["scorecard"]:
            d["scorecard"] = cards.get(d["repo"])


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


def pct(x):
    """Percent rounded half up, the same way the page rounds."""
    return int(100 * x + 0.5)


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
    lines.append(f"- Scorecard results older than {MAX_AGE_DAYS} days, counted as no data: {len(STALE)} repositories")
    lines.append(f"- Repos whose Scorecard result was found under an old name GitHub redirects: {len(OLD_NAMES)}")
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
            cells.append(f"{pct(r['share'])}% ({pct(r['ci_low'])}-{pct(r['ci_high'])})"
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


def write_page(rows_roots, info, checks, well, results, flagged):
    by = {(r["definition"], r["ecosystem"]): r for r in results}
    point = lambda r: {"share": r["share"], "lo": r["ci_low"], "hi": r["ci_high"],
                       "k": r["roots_with_weak_dependency"], "n": r["well_scored_roots"]}
    uniq = {(r["system"], n, v) for r in rows_roots for n, v, _ in r["deps"]}
    scored = [info[k] for k in uniq if info[k]["scorecard"]]
    overall = {}
    for r in results:
        if r["kind"] == "overall" and r["well_scored_roots"]:
            overall.setdefault(r["ecosystem"], []).append(dict(point(r), t=int(r["definition"].rsplit(" ", 1)[1])))
    base = flagged["Overall score < 4"]
    checks_out = []
    for c in checks:
        have = sum(1 for d in scored if d["scorecard"]["checks"].get(c) is not None and d["scorecard"]["checks"][c] >= 0)
        label = f"{c} low (0-4)"
        checks_out.append(dict(point(by[(label, "ALL")]), name=c, coverage=round(have / max(len(scored), 1), 3),
                               overlap=round(jaccard(flagged[label], base), 2)))
    table = []
    for label in dict.fromkeys(r["definition"] for r in results):
        row = {"definition": label, "kind": by[(label, "ALL")]["kind"]}
        for e in ("NPM", "PYPI", "CARGO", "ALL"):
            if (label, e) in by and by[(label, e)]["well_scored_roots"]:
                row[e] = point(by[(label, e)])
        table.append(row)
    data = {
        "roots": len(rows_roots), "well": len(well), "deps": len(uniq),
        "defs": len({r["definition"] for r in results}),
        "well_by": dict(Counter(r["system"] for r in well)),
        "overall": overall, "checks": checks_out,
        "osv": point(by[("Known OSV vulnerability in the used version", "ALL")]),
        "table": table, "skipped": SKIPPED,
    }
    with open(os.path.join(HERE, "page_template.html"), encoding="utf-8") as f:
        html = f.read()
    html = (html.replace("__DATA__", json.dumps(data))
                .replace("__DATE__", RUN_DATE.isoformat())
                .replace("__SITE_URL__", SITE_URL)
                .replace("__REPO_URL__", REPO_URL))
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
    write_page(rows_roots, info, checks, well, results, flagged)
    print(report)


if __name__ == "__main__":
    main()
