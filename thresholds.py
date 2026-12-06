"""Thresholds sensitivity check for the BEAR inherited-risk study.

Question 2 of the study: how often do well-scored projects depend on weak
packages? The answer depends on what "weak" means. This script collects one
small sample and answers the question under several definitions, so the
effect of the threshold choice can be seen.

Data sources (all public, no login):
  deps.dev v3      dependency graphs and source-repo links
  Scorecard API    OpenSSF Scorecard results per GitHub repo
  OSV              known vulnerabilities per package version

Usage: python thresholds.py            (writes data/ and results.md)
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

# A convenience sample of widely used packages. How to pick a fair sample is
# itself an open design question in the study; this list is only for the check.
ROOTS = {
    "PYPI": ["requests", "flask", "django", "fastapi", "pandas", "scikit-learn",
             "boto3", "sqlalchemy", "celery", "pytest", "black", "httpx",
             "pydantic", "matplotlib", "aiohttp"],
    "NPM": ["express", "react", "next", "axios", "lodash", "webpack", "eslint",
            "jest", "typescript", "vue", "@angular/core", "mongoose",
            "socket.io", "vite", "prettier"],
}
OSV_ECOSYSTEM = {"PYPI": "PyPI", "NPM": "npm"}
WELL_SCORED = 7.0  # a root counts as "well-scored" at or above this overall score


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
    for v in versions[:15]:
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
    for system, names in ROOTS.items():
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
    for r in rows_roots:
        for n, v, rel in r["deps"]:
            d = info[(r["system"], n, v)]
            rows_deps.append({"root": f"{r['system']}/{r['name']}", "system": r["system"], "name": n,
                              "version": v, "relation": rel, "repo": d["repo"] or "",
                              "score": "" if not d["scorecard"] else d["scorecard"]["score"],
                              "maintained": "" if not d["scorecard"] else d["scorecard"]["checks"].get("Maintained", ""),
                              "vulns": " ".join(d["vulns"])})
    return rows_roots, rows_deps, info


# Each definition says when a dependency counts as weak. None means "no data".
def make_defs():
    def overall(t):
        return lambda d: None if not d["scorecard"] else d["scorecard"]["score"] < t
    def check(name, t):
        def f(d):
            if not d["scorecard"]:
                return None
            s = d["scorecard"]["checks"].get(name)
            return None if s is None or s < 0 else s < t
        return f
    known_vuln = lambda d: bool(d["vulns"])
    return [
        ("Overall score < 3", overall(3)),
        ("Overall score < 4", overall(4)),
        ("Overall score < 5", overall(5)),
        ("Overall score < 6", overall(6)),
        ("Maintained check < 3", check("Maintained", 3)),
        ("Code-Review check < 3", check("Code-Review", 3)),
        ("Known OSV vulnerability in the used version", known_vuln),
        ("Overall < 4 OR known OSV vulnerability",
         lambda d: (overall(4)(d) is True) or known_vuln(d) or (None if not d["scorecard"] else False)),
    ]


def analyse(rows_roots, info):
    well = [r for r in rows_roots if r["scorecard"] and r["scorecard"]["score"] >= WELL_SCORED]
    lines = []
    total_deps = sum(len(r["deps"]) for r in rows_roots)
    with_card = sum(1 for r in rows_roots for n, v, _ in r["deps"] if info[(r["system"], n, v)]["scorecard"])
    per_system = Counter(r["system"] for r in rows_roots)
    lines.append(f"- Roots: {len(rows_roots)} ({', '.join(f'{k} {n}' for k, n in per_system.items())}); "
                 f"well-scored (overall >= {WELL_SCORED:g}): {len(well)}")
    lines.append("- Well-scored roots: " + ", ".join(f"{r['name']} ({r['scorecard']['score']})" for r in well))
    lines.append(f"- Dependency versions (direct + transitive, counted per root): {total_deps}; "
                 f"with a Scorecard result: {with_card} ({100 * with_card / max(total_deps, 1):.0f}%)")
    lines.append("")
    lines.append("| Definition of a weak dependency | Well-scored roots with at least one weak dependency | Share |")
    lines.append("|---|---|---|")
    shared = {}
    which = {}
    for label, f in make_defs():
        hit = 0
        hits = []
        c = Counter()
        for r in well:
            weak = set()
            for n, v, _ in r["deps"]:
                d = info[(r["system"], n, v)]
                if f(d):
                    weak.add(f"{r['system']}/{n}")
            hit += bool(weak)
            if weak:
                hits.append(f"{r['name']} ({', '.join(sorted(w.split('/', 1)[1] for w in weak)[:4])}{', ...' if len(weak) > 4 else ''})")
            c.update(weak)
        lines.append(f"| {label} | {hit} of {len(well)} | {100 * hit / max(len(well), 1):.0f}% |")
        shared[label] = c
        which[label] = hits
    lines.append("")
    lines.append("Which well-scored roots are counted, with some of their weak dependencies:")
    lines.append("")
    for label, hits in which.items():
        lines.append(f"- {label}: " + ("; ".join(hits) if hits else "none"))
    lines.append("")
    lines.append("Most shared weak dependencies under \"Overall < 4 OR known OSV vulnerability\" "
                 "(number of well-scored roots that pull each one in):")
    lines.append("")
    for name, n in shared["Overall < 4 OR known OSV vulnerability"].most_common(10):
        lines.append(f"- {name}: {n}")
    return "\n".join(lines)


def main():
    rows_roots, rows_deps, info = collect()
    os.makedirs(os.path.join(HERE, "data"), exist_ok=True)
    with open(os.path.join(HERE, "data", "dependencies.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows_deps[0].keys()))
        w.writeheader()
        w.writerows(rows_deps)
    with open(os.path.join(HERE, "data", "roots.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["system", "name", "version", "repo", "score", "scorecard_date", "dependency_count"])
        for r in rows_roots:
            sc = r["scorecard"] or {}
            w.writerow([r["system"], r["name"], r["version"], r["repo"] or "", sc.get("score", ""),
                        sc.get("date", ""), len(r["deps"])])
    report = analyse(rows_roots, info)
    with open(os.path.join(HERE, "results.md"), "w", encoding="utf-8") as f:
        f.write("# Thresholds check: results\n\n" + report + "\n")
    print(report)


if __name__ == "__main__":
    main()
