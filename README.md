# Scorecard thresholds check

How much does the definition of a "weak" dependency change the answer to the OpenSSF BEAR question
"do well-scored projects inherit risk from weak dependencies"? This check answers that question
29 times on the same sample, once per definition, across npm, PyPI and crates.io.

**Live page: https://bhuvan-somisetty.github.io/scorecard-thresholds-check/** ·
Full tables: [`results.md`](results.md) · Data: [`data/`](data)

![Share of well-scored roots with a weak dependency for each overall Scorecard cut-off](docs/overall-thresholds.png)

## Key findings (data from 2026-12-11)

- **The cut-off moves the answer more than anything else.** Across all three ecosystems, the share of
  well-scored roots with at least one weak dependency is 18% when weak means an overall score below 3,
  30% below 4, 39% below 5 and 70% below 9. The steepest change is between 3 and 5.
- **One global cut-off hides ecosystem differences.** At "overall below 3", 42% of well-scored npm roots
  already have a weak dependency (95% interval 19-68%) against 0% of PyPI roots (0-17%). The intervals
  don't overlap.
- **Overall score and single checks point at different packages.** The weak packages flagged by a single
  low check overlap only partly with those flagged by "overall below 4" (Jaccard 0.65 for Maintained,
  0.50 for Code-Review, 0.47 for SAST, 0.43 for Branch-Protection, 0.25 for Pinned-Dependencies and
  0.21 for Token-Permissions). Choosing between the overall score and individual checks changes which
  packages a report names, not only how many.
- **Take vulnerabilities from OSV, not from the Scorecard check.** Scorecard's Vulnerabilities check is
  present for only 2% of dependencies in the public API. OSV, queried for the exact version each root
  uses, finds a known vulnerability under 12% of well-scored roots, against 6% from the check.
- **Some checks are mostly missing from the public API.** CI-Tests, Contributors, Dependency-Update-Tool,
  Signed-Releases and Vulnerabilities have data for 3% or less of dependencies, Packaging for 13%. Their
  near-zero shares mean no data, not low risk, so they shouldn't be used as thresholds on API data alone.
- **Checks that almost everything fails don't separate anything.** CII-Best-Practices (70%) and SAST (61%)
  flag most well-scored roots, so on their own they say little about which dependencies need help.

![Same question with one Scorecard check at a time](docs/single-checks.png)

**Corrections.** *2026-12-10:* repository names were lowercased before the Scorecard lookup, and the API
matches names case-sensitively, so dependencies in repos such as `BurntSushi/*` and `Amanieu/*` looked
unscored. *2026-12-11:* retrying only on a miss was not enough, because a lowercase name can also return
an old result instead of nothing (`microsoft/tslib` returns a result from 2022, `Microsoft/tslib` one from
November 2026). Lookups now ask with the name deps.dev reports first, and results older than 90 days count
as no data (16 repositories). The numbers above are from the corrected run on fresh data; every finding
still holds, with smaller shares. The same casing problem was found in the community pilot in
[ossf/wg-bear#40](https://github.com/ossf/wg-bear/pull/40). *2026-12-29:* the Scorecard API also answers 404
for repos it has a result for, from its cache and on fresh requests
([ossf/scorecard-webapp#1087](https://github.com/ossf/scorecard-webapp/issues/1087), found by
[@YajatGupta07](https://github.com/YajatGupta07) in [ossf/wg-bear#101](https://github.com/ossf/wg-bear/issues/101)).
Each 404 is now asked again up to 10 times with a new query string, and only counted as no data if all
of them are 404. On the 2026-12-11 data this fills in 15 repositories, including the roots `click`, `jinja2`
and `certifi`, so there are 30 well-scored roots instead of 29 (`click` is new). The findings hold. *2027-01-02:* some
repos have no Scorecard result under their current name only because they moved, and the API still has
it under the old one (`react/react` is 404, `facebook/react` has 7.3), found by
[@YajatGupta07](https://github.com/YajatGupta07) in [ossf/wg-bear#101](https://github.com/ossf/wg-bear/issues/101).
A repo with no result is now also looked up under the names its packages linked in earlier releases,
if GitHub redirects that name to the current repo. This fills 21 repositories and 96 dependency rows,
and the roots `react`, `react-dom`, `coverage`, `jest`, `sass-loader` and `lint-staged`, so there are 33
well-scored roots (`react`, `react-dom` and `coverage` are new). The findings hold.

## Suggestion for the study

Report a few definitions side by side instead of one number: overall score below 4, Maintained low,
Code-Review low, and known OSV vulnerabilities in the exact version used. Show them per ecosystem with
intervals, and publish how many dependencies each check has data for.

## What it checks

Study question 2 on the [BEAR mentorship page](https://mentorship.linuxfoundation.org/programs/fa3d8ae0-1ee1-4589-9d9e-00a9b3edd61a):
how often do well-scored projects depend on low-scoring or vulnerable packages? The answer depends on
what "low-scoring" means, which is the open design question "Thresholds: what counts as a good or low
score, and do we use the overall score or individual checks?" This check measures both halves of that
question on real data.

It sits next to [scorecard-check-map](https://github.com/bhuvan-somisetty/scorecard-check-map), which covers
question 1 (which checks fail most often, per ecosystem) and fair reporting.

## Method

1. **Roots:** the 50 most depended-on packages in npm, PyPI and crates.io (ecosyste.ms
   `dependent_packages_count`, the same sample as scorecard-check-map), listed in `data/sample-roots.csv`.
2. **Version:** for each root, the newest stable release that deps.dev has a dependency graph for.
   deps.dev could not resolve any of the 60 newest releases for 10 roots, which are left out:
   npm babel-eslint, babel-preset-es2015, node-sass; PyPI odoo; crates.io tokio, clap, syn, bytes, toml,
   http. That leaves 140 roots (npm 47, PyPI 49, crates.io 44).
3. **Dependencies:** direct and transitive dependencies from deps.dev, 4,360 dependency versions counted per
   root, 2,128 unique.
4. **Scores:** each dependency's GitHub repo from its deps.dev source-repo link, and that repo's latest
   result from the public Scorecard API. 85% of unique dependency versions have one (npm 89%, crates.io 79%,
   PyPI 76%). The lookup retries with the repository name deps.dev reports, because the API matches
   names case-sensitively, and asks again up to 10 times on a 404, because the API sometimes answers
   404 for a repo it has scored. A repo with no result is also looked up under old names: the repos its
   packages linked in up to 12 earlier releases (spread over the release history), kept only if GitHub
   redirects the old name to the current repo.
5. **Vulnerabilities:** OSV `querybatch` for the exact version used.
6. **Well-scored root:** overall Scorecard score 7 or higher. 33 roots (PyPI 19, npm 12, crates.io 2).
7. **Definitions:** overall score below 1 to 9; each single check low (0 to 4, the same cut as
   scorecard-check-map); a known OSV vulnerability; and overall below 4 or a known OSV vulnerability.
   A dependency with no Scorecard result, or a check that is missing or -1, counts as no data, never as weak.
8. **Shares** come with 95% Wilson intervals. **Agreement** between definitions is the Jaccard overlap of the
   weak packages each one flags across all well-scored roots.

## Limits

- 33 well-scored roots is enough to see the large effects above, not small ones. crates.io has only 2, so
  its numbers are shown but not interpreted.
- deps.dev resolves the dependency graph of a published release, not a project's lockfile, so the versions
  are what a fresh install would get today.
- Go is left out: deps.dev has no dependency graphs for Go modules.
- Scorecard results come from the public API, so the data gaps above apply. The old-name lookup reads
  only some earlier releases, so it can miss a rename. Results that were not cached on 2026-12-11 are
  from the day they were asked for, so a few are newer than the rest of the data.

## Files

- `thresholds.py`: collects the data and writes everything below.
- `data/results.csv`: one row per definition and ecosystem, with counts, share and interval.
- `data/dependencies.csv`: every dependency version per root with its overall score, every check and OSV IDs.
- `data/roots.csv`, `data/sample-roots.csv`: the roots and the sample they came from.
- `results.md`: all tables, including data coverage per check and the agreement table.
- `page_template.html`: the live page; `thresholds.py` fills in the data and writes `docs/index.html`.
- `docs/`: the live page with its icon and preview image, and the two charts used in this README (served by GitHub Pages).

An earlier version (2026-12-06) ran 8 definitions on 29 npm and PyPI roots; it is in the git history.

## Run it

```
pip install -r requirements.txt
python thresholds.py
python -m unittest discover -s tests -t .
```

No login or API key is needed. The old-name lookup uses the GitHub API; set `GITHUB_TOKEN` to avoid its
limit of 60 requests an hour without a token. API responses are cached (set `BEAR_CACHE` to choose the folder), so a
rerun with a warm cache rebuilds every number, chart and the page in about a minute. Scorecard 404s are not
cached, so a rerun asks for them again. Set `BEAR_RUN_DATE=2026-12-11` to keep the 90-day window of the
published data.

## License

MIT, see [LICENSE](LICENSE).
