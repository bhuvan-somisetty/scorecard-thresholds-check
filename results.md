# Thresholds check: results

- Roots: 138 (CARGO 42, NPM 47, PYPI 49); well-scored (overall >= 7): 28 (CARGO 3, NPM 8, PYPI 17)
- Dependency versions (direct + transitive): 4017 counted per root, 1948 unique
- Unique dependency versions with a Scorecard result: CARGO 374 of 543 (69%), NPM 981 of 1270 (77%), PYPI 89 of 135 (66%)

Share of well-scored roots with at least one weak dependency (95% Wilson interval):

| Definition | CARGO | NPM | PYPI | All |
|---|---|---|---|---|
| Overall score < 1 | 0% (0-56) | 0% (0-32) | 0% (0-18) | 0% (0-12) |
| Overall score < 2 | 0% (0-56) | 12% (2-47) | 0% (0-18) | 4% (1-18) |
| Overall score < 3 | 0% (0-56) | 62% (31-86) | 0% (0-18) | 18% (8-36) |
| Overall score < 4 | 33% (6-79) | 75% (41-93) | 18% (6-41) | 36% (21-54) |
| Overall score < 5 | 67% (21-94) | 75% (41-93) | 35% (17-59) | 50% (33-67) |
| Overall score < 6 | 67% (21-94) | 75% (41-93) | 47% (26-69) | 57% (39-74) |
| Overall score < 7 | 67% (21-94) | 75% (41-93) | 59% (36-78) | 64% (46-79) |
| Overall score < 8 | 100% (44-100) | 75% (41-93) | 59% (36-78) | 68% (49-82) |
| Overall score < 9 | 100% (44-100) | 75% (41-93) | 76% (53-90) | 79% (60-90) |
| Binary-Artifacts low (0-4) | 33% (6-79) | 12% (2-47) | 35% (17-59) | 29% (15-47) |
| Branch-Protection low (0-4) | 67% (21-94) | 75% (41-93) | 65% (41-83) | 68% (49-82) |
| CI-Tests low (0-4) | 0% (0-56) | 25% (7-59) | 6% (1-27) | 11% (4-27) |
| CII-Best-Practices low (0-4) | 100% (44-100) | 75% (41-93) | 76% (53-90) | 79% (60-90) |
| Code-Review low (0-4) | 67% (21-94) | 75% (41-93) | 59% (36-78) | 64% (46-79) |
| Contributors low (0-4) | 0% (0-56) | 0% (0-32) | 0% (0-18) | 0% (0-12) |
| Dangerous-Workflow low (0-4) | 0% (0-56) | 0% (0-32) | 0% (0-18) | 0% (0-12) |
| Dependency-Update-Tool low (0-4) | 0% (0-56) | 12% (2-47) | 6% (1-27) | 7% (2-23) |
| Fuzzing low (0-4) | 67% (21-94) | 75% (41-93) | 59% (36-78) | 64% (46-79) |
| License low (0-4) | 0% (0-56) | 12% (2-47) | 6% (1-27) | 7% (2-23) |
| Maintained low (0-4) | 67% (21-94) | 75% (41-93) | 41% (22-64) | 54% (36-70) |
| Packaging low (0-4) | 0% (0-56) | 0% (0-32) | 0% (0-18) | 0% (0-12) |
| Pinned-Dependencies low (0-4) | 67% (21-94) | 75% (41-93) | 65% (41-83) | 68% (49-82) |
| SAST low (0-4) | 100% (44-100) | 75% (41-93) | 65% (41-83) | 71% (53-85) |
| Security-Policy low (0-4) | 67% (21-94) | 75% (41-93) | 53% (31-74) | 61% (42-76) |
| Signed-Releases low (0-4) | 0% (0-56) | 0% (0-32) | 35% (17-59) | 21% (10-40) |
| Token-Permissions low (0-4) | 100% (44-100) | 75% (41-93) | 41% (22-64) | 57% (39-74) |
| Vulnerabilities low (0-4) | 0% (0-56) | 12% (2-47) | 6% (1-27) | 7% (2-23) |
| Known OSV vulnerability in the used version | 33% (6-79) | 38% (14-69) | 6% (1-27) | 18% (8-36) |
| Overall < 4 OR known OSV vulnerability | 67% (21-94) | 75% (41-93) | 18% (6-41) | 39% (24-58) |

Data per check: unique dependency versions with a Scorecard result that include the check (a missing or -1 check counts as no data, never as weak):

| Check | With data |
|---|---|
| Binary-Artifacts | 1443 of 1444 (100%) |
| Branch-Protection | 1089 of 1444 (75%) |
| CI-Tests | 53 of 1444 (4%) |
| CII-Best-Practices | 1444 of 1444 (100%) |
| Code-Review | 1444 of 1444 (100%) |
| Contributors | 53 of 1444 (4%) |
| Dangerous-Workflow | 1193 of 1444 (83%) |
| Dependency-Update-Tool | 66 of 1444 (5%) |
| Fuzzing | 1441 of 1444 (100%) |
| License | 1444 of 1444 (100%) |
| Maintained | 1444 of 1444 (100%) |
| Packaging | 191 of 1444 (13%) |
| Pinned-Dependencies | 1196 of 1444 (83%) |
| SAST | 1389 of 1444 (96%) |
| Security-Policy | 1444 of 1444 (100%) |
| Signed-Releases | 33 of 1444 (2%) |
| Token-Permissions | 1193 of 1444 (83%) |
| Vulnerabilities | 68 of 1444 (5%) |

Agreement with "Overall score < 4": Jaccard overlap of the weak packages each definition flags (1 = the same packages, 0 = no overlap):

| Definition | Weak packages flagged | Overlap with overall < 4 |
|---|---|---|
| Overall score < 1 | 0 | 0.00 |
| Overall score < 2 | 15 | 0.24 |
| Overall score < 3 | 34 | 0.55 |
| Overall score < 5 | 95 | 0.65 |
| Overall score < 6 | 132 | 0.47 |
| Overall score < 7 | 155 | 0.40 |
| Overall score < 8 | 216 | 0.29 |
| Overall score < 9 | 229 | 0.27 |
| Binary-Artifacts low (0-4) | 18 | 0.23 |
| Branch-Protection low (0-4) | 128 | 0.38 |
| CI-Tests low (0-4) | 10 | 0.00 |
| CII-Best-Practices low (0-4) | 223 | 0.28 |
| Code-Review low (0-4) | 137 | 0.44 |
| Contributors low (0-4) | 0 | 0.00 |
| Dangerous-Workflow low (0-4) | 0 | 0.00 |
| Dependency-Update-Tool low (0-4) | 2 | 0.00 |
| Fuzzing low (0-4) | 191 | 0.31 |
| License low (0-4) | 5 | 0.00 |
| Maintained low (0-4) | 107 | 0.56 |
| Packaging low (0-4) | 0 | 0.00 |
| Pinned-Dependencies low (0-4) | 99 | 0.22 |
| SAST low (0-4) | 140 | 0.44 |
| Security-Policy low (0-4) | 73 | 0.31 |
| Signed-Releases low (0-4) | 6 | 0.00 |
| Token-Permissions low (0-4) | 112 | 0.22 |
| Vulnerabilities low (0-4) | 5 | 0.00 |
| Known OSV vulnerability in the used version | 4 | 0.00 |
| Overall < 4 OR known OSV vulnerability | 66 | 0.94 |
