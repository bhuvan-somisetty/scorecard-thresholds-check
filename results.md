# Thresholds check: results

- Roots: 140 (CARGO 44, NPM 47, PYPI 49); well-scored (overall >= 7): 29 (CARGO 2, NPM 10, PYPI 17)
- Dependency versions (direct + transitive): 4360 counted per root, 2128 unique
- Unique dependency versions with a Scorecard result: CARGO 561 of 716 (78%), NPM 1073 of 1277 (84%), PYPI 94 of 135 (70%)
- Scorecard results older than 90 days, counted as no data: 16 repositories

Share of well-scored roots with at least one weak dependency (95% Wilson interval):

| Definition | CARGO | NPM | PYPI | All |
|---|---|---|---|---|
| Overall score < 1 | 0% (0-66) | 0% (0-28) | 0% (0-18) | 0% (0-12) |
| Overall score < 2 | 0% (0-66) | 20% (6-51) | 0% (0-18) | 7% (2-22) |
| Overall score < 3 | 50% (10-91) | 50% (24-76) | 0% (0-18) | 21% (10-38) |
| Overall score < 4 | 50% (10-91) | 60% (31-83) | 18% (6-41) | 35% (20-53) |
| Overall score < 5 | 50% (10-91) | 60% (31-83) | 35% (17-59) | 45% (28-63) |
| Overall score < 6 | 50% (10-91) | 60% (31-83) | 47% (26-69) | 52% (34-69) |
| Overall score < 7 | 50% (10-91) | 60% (31-83) | 59% (36-78) | 59% (41-75) |
| Overall score < 8 | 100% (34-100) | 70% (40-89) | 59% (36-78) | 66% (47-80) |
| Overall score < 9 | 100% (34-100) | 70% (40-89) | 77% (53-90) | 76% (58-88) |
| Binary-Artifacts low (0-4) | 0% (0-66) | 10% (2-40) | 35% (17-59) | 24% (12-42) |
| Branch-Protection low (0-4) | 50% (10-91) | 60% (31-83) | 65% (41-83) | 62% (44-77) |
| CI-Tests low (0-4) | 0% (0-66) | 20% (6-51) | 6% (1-27) | 10% (4-26) |
| CII-Best-Practices low (0-4) | 100% (34-100) | 70% (40-89) | 77% (53-90) | 76% (58-88) |
| Code-Review low (0-4) | 50% (10-91) | 60% (31-83) | 59% (36-78) | 59% (41-75) |
| Contributors low (0-4) | 0% (0-66) | 0% (0-28) | 0% (0-18) | 0% (0-12) |
| Dangerous-Workflow low (0-4) | 0% (0-66) | 0% (0-28) | 0% (0-18) | 0% (0-12) |
| Dependency-Update-Tool low (0-4) | 0% (0-66) | 0% (0-28) | 0% (0-18) | 0% (0-12) |
| Fuzzing low (0-4) | 50% (10-91) | 60% (31-83) | 59% (36-78) | 59% (41-75) |
| License low (0-4) | 0% (0-66) | 20% (6-51) | 6% (1-27) | 10% (4-26) |
| Maintained low (0-4) | 50% (10-91) | 60% (31-83) | 41% (22-64) | 48% (31-66) |
| Packaging low (0-4) | 0% (0-66) | 0% (0-28) | 0% (0-18) | 0% (0-12) |
| Pinned-Dependencies low (0-4) | 50% (10-91) | 60% (31-83) | 65% (41-83) | 62% (44-77) |
| SAST low (0-4) | 100% (34-100) | 60% (31-83) | 65% (41-83) | 66% (47-80) |
| Security-Policy low (0-4) | 50% (10-91) | 60% (31-83) | 53% (31-74) | 55% (38-72) |
| Signed-Releases low (0-4) | 0% (0-66) | 10% (2-40) | 35% (17-59) | 24% (12-42) |
| Token-Permissions low (0-4) | 100% (34-100) | 70% (40-89) | 41% (22-64) | 55% (38-72) |
| Vulnerabilities low (0-4) | 0% (0-66) | 10% (2-40) | 6% (1-27) | 7% (2-22) |
| Known OSV vulnerability in the used version | 0% (0-66) | 30% (11-60) | 6% (1-27) | 14% (6-31) |
| Overall < 4 OR known OSV vulnerability | 50% (10-91) | 60% (31-83) | 18% (6-41) | 35% (20-53) |

Data per check: unique dependency versions with a Scorecard result that include the check (a missing or -1 check counts as no data, never as weak):

| Check | With data |
|---|---|
| Binary-Artifacts | 1727 of 1728 (100%) |
| Branch-Protection | 1247 of 1728 (72%) |
| CI-Tests | 38 of 1728 (2%) |
| CII-Best-Practices | 1728 of 1728 (100%) |
| Code-Review | 1728 of 1728 (100%) |
| Contributors | 38 of 1728 (2%) |
| Dangerous-Workflow | 1448 of 1728 (84%) |
| Dependency-Update-Tool | 38 of 1728 (2%) |
| Fuzzing | 1728 of 1728 (100%) |
| License | 1728 of 1728 (100%) |
| Maintained | 1728 of 1728 (100%) |
| Packaging | 233 of 1728 (13%) |
| Pinned-Dependencies | 1451 of 1728 (84%) |
| SAST | 1663 of 1728 (96%) |
| Security-Policy | 1728 of 1728 (100%) |
| Signed-Releases | 59 of 1728 (3%) |
| Token-Permissions | 1448 of 1728 (84%) |
| Vulnerabilities | 38 of 1728 (2%) |

Agreement with "Overall score < 4": Jaccard overlap of the weak packages each definition flags (1 = the same packages, 0 = no overlap):

| Definition | Weak packages flagged | Overlap with overall < 4 |
|---|---|---|
| Overall score < 1 | 0 | 0.00 |
| Overall score < 2 | 16 | 0.23 |
| Overall score < 3 | 39 | 0.56 |
| Overall score < 5 | 99 | 0.71 |
| Overall score < 6 | 132 | 0.53 |
| Overall score < 7 | 154 | 0.45 |
| Overall score < 8 | 229 | 0.31 |
| Overall score < 9 | 240 | 0.29 |
| Binary-Artifacts low (0-4) | 16 | 0.21 |
| Branch-Protection low (0-4) | 124 | 0.44 |
| CI-Tests low (0-4) | 7 | 0.00 |
| CII-Best-Practices low (0-4) | 233 | 0.30 |
| Code-Review low (0-4) | 135 | 0.51 |
| Contributors low (0-4) | 0 | 0.00 |
| Dangerous-Workflow low (0-4) | 0 | 0.00 |
| Dependency-Update-Tool low (0-4) | 0 | 0.00 |
| Fuzzing low (0-4) | 188 | 0.36 |
| License low (0-4) | 7 | 0.03 |
| Maintained low (0-4) | 103 | 0.65 |
| Packaging low (0-4) | 0 | 0.00 |
| Pinned-Dependencies low (0-4) | 96 | 0.25 |
| SAST low (0-4) | 144 | 0.49 |
| Security-Policy low (0-4) | 70 | 0.39 |
| Signed-Releases low (0-4) | 27 | 0.00 |
| Token-Permissions low (0-4) | 134 | 0.21 |
| Vulnerabilities low (0-4) | 4 | 0.00 |
| Known OSV vulnerability in the used version | 3 | 0.00 |
| Overall < 4 OR known OSV vulnerability | 73 | 0.96 |
