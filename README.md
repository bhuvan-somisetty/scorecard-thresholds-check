# Scorecard thresholds check

A small check for the OpenSSF BEAR WG study on inherited supply chain risk: how much does
the definition of a "weak" dependency change the answer?

Run on 2026-12-06. Script: `thresholds.py`. Full results, including which packages each row
counts: `results.md`. Raw data: `data/roots.csv`, `data/dependencies.csv`.

## What it checks

Study question 2: how often do well-scored projects depend on weak packages?
The answer depends on what "weak" means, which is the open design question "Thresholds"
on the program page. This check answers question 2 several times on the same sample,
once per definition, to see how much the choice moves the answer.

## How

1. 30 widely used packages (15 PyPI, 15 npm), a convenience sample. boto3 was skipped
   (deps.dev has no dependency graph for its recent releases), so 29 roots: 14 PyPI, 15 npm.
2. For each root, the newest stable release that deps.dev has a dependency graph for.
   Direct and transitive dependencies from deps.dev (835 dependency versions in total).
3. Each dependency's GitHub repo (deps.dev source-repo link), its Scorecard result
   (Scorecard API, results dated mostly 2026-11-30), and known vulnerabilities in the exact
   version used (OSV querybatch).
4. "Well-scored" root: overall Scorecard score 7 or higher. 12 of the 29 roots: requests,
   flask, pandas, scikit-learn, celery, pytest, black, matplotlib, express, axios, webpack,
   @angular/core. `results.md` lists which of them each row counts.

## Results

Share of the 12 well-scored roots with at least one weak dependency:

| Weak means | Share |
|---|---|
| Overall score < 4 | 33% (4 of 12) |
| Overall score < 5 | 50% (6 of 12) |
| Overall score < 6 | 75% (9 of 12) |
| Maintained check < 3 | 67% (8 of 12) |
| Code-Review check < 3 | 67% (8 of 12) |
| Known OSV vulnerability in the used version | 8% (1 of 12) |

Same sample, same data: the answer runs from 8% to 75% depending on the definition.

## What stands out

- Moving the overall cut-off from 4 to 6 more than doubles the answer (33% to 75%).
- Per-check definitions behave differently from the overall score. "Maintained < 3"
  flags stable, finished libraries such as six, itsdangerous, h11 and pygments, which
  get few commits because they rarely need changes. Counting those as weak may say more
  about the check than about the risk, which connects to the "fair reporting" question.
- Known vulnerabilities are rare in the newest releases (1 of 12 well-scored roots:
  webpack pulls a terser version with an advisory). Older pinned versions in real
  projects would likely show more.
- 30% of dependency versions have no Scorecard result, so the "missing data" choice
  also changes these numbers.

## Limits

- Small convenience sample; not a fair or representative sample.
- Newest releases only, not what real projects pin.
- Only GitHub repos have Scorecard results.
- Shared-weak-package counts are too small here (at most 2 roots) to answer question 3.

## Open question

For question 2, should "weak" be the overall score, a few specific checks, or both
reported side by side? And should checks like Maintained be adjusted for small,
finished packages?

## Run it

Python 3.10+ and no extra packages. All three APIs are public and need no login.

```
python thresholds.py
```

It writes `results.md` and the CSVs in `data/`. Responses are cached under
`%LOCALAPPDATA%/bear-thresholds-cache` (or set `BEAR_CACHE`), so a second run is fast.
Scorecard and OSV data change over time, so later runs can give slightly different numbers.
