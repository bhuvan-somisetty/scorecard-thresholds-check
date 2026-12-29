# Thresholds check: results

- Roots: 140 (CARGO 44, NPM 47, PYPI 49); well-scored (overall >= 7): 30 (CARGO 2, NPM 10, PYPI 18)
- Dependency versions (direct + transitive): 4360 counted per root, 2128 unique
- Unique dependency versions with a Scorecard result: CARGO 566 of 716 (79%), NPM 1082 of 1277 (85%), PYPI 97 of 135 (72%)
- Scorecard results older than 90 days, counted as no data: 17 repositories

Share of well-scored roots with at least one weak dependency (95% Wilson interval):

| Definition | CARGO | NPM | PYPI | All |
|---|---|---|---|---|
| Overall score < 1 | 0% (0-66) | 0% (0-28) | 0% (0-18) | 0% (0-11) |
| Overall score < 2 | 0% (0-66) | 20% (6-51) | 0% (0-18) | 7% (2-21) |
| Overall score < 3 | 50% (10-91) | 50% (24-76) | 0% (0-18) | 20% (10-37) |
| Overall score < 4 | 50% (10-91) | 60% (31-83) | 17% (6-39) | 33% (19-51) |
| Overall score < 5 | 50% (10-91) | 60% (31-83) | 33% (16-56) | 43% (27-61) |
| Overall score < 6 | 50% (10-91) | 60% (31-83) | 44% (25-66) | 50% (33-67) |
| Overall score < 7 | 50% (10-91) | 60% (31-83) | 61% (39-80) | 60% (42-75) |
| Overall score < 8 | 100% (34-100) | 70% (40-89) | 61% (39-80) | 67% (49-81) |
| Overall score < 9 | 100% (34-100) | 70% (40-89) | 72% (49-88) | 73% (56-86) |
| Binary-Artifacts low (0-4) | 0% (0-66) | 10% (2-40) | 33% (16-56) | 23% (12-41) |
| Branch-Protection low (0-4) | 50% (10-91) | 60% (31-83) | 67% (44-84) | 63% (46-78) |
| CI-Tests low (0-4) | 0% (0-66) | 20% (6-51) | 6% (1-26) | 10% (4-26) |
| CII-Best-Practices low (0-4) | 100% (34-100) | 70% (40-89) | 72% (49-88) | 73% (56-86) |
| Code-Review low (0-4) | 50% (10-91) | 60% (31-83) | 56% (34-75) | 57% (39-73) |
| Contributors low (0-4) | 0% (0-66) | 0% (0-28) | 0% (0-18) | 0% (0-11) |
| Dangerous-Workflow low (0-4) | 0% (0-66) | 0% (0-28) | 0% (0-18) | 0% (0-11) |
| Dependency-Update-Tool low (0-4) | 0% (0-66) | 0% (0-28) | 0% (0-18) | 0% (0-11) |
| Fuzzing low (0-4) | 50% (10-91) | 60% (31-83) | 61% (39-80) | 60% (42-75) |
| License low (0-4) | 0% (0-66) | 20% (6-51) | 6% (1-26) | 10% (4-26) |
| Maintained low (0-4) | 50% (10-91) | 60% (31-83) | 39% (20-61) | 47% (30-64) |
| Packaging low (0-4) | 0% (0-66) | 0% (0-28) | 0% (0-18) | 0% (0-11) |
| Pinned-Dependencies low (0-4) | 50% (10-91) | 60% (31-83) | 61% (39-80) | 60% (42-75) |
| SAST low (0-4) | 100% (34-100) | 60% (31-83) | 61% (39-80) | 63% (46-78) |
| Security-Policy low (0-4) | 50% (10-91) | 60% (31-83) | 50% (29-71) | 53% (36-70) |
| Signed-Releases low (0-4) | 0% (0-66) | 10% (2-40) | 39% (20-61) | 27% (14-44) |
| Token-Permissions low (0-4) | 100% (34-100) | 70% (40-89) | 39% (20-61) | 53% (36-70) |
| Vulnerabilities low (0-4) | 0% (0-66) | 10% (2-40) | 6% (1-26) | 7% (2-21) |
| Known OSV vulnerability in the used version | 0% (0-66) | 30% (11-60) | 6% (1-26) | 13% (5-30) |
| Overall < 4 OR known OSV vulnerability | 50% (10-91) | 60% (31-83) | 17% (6-39) | 33% (19-51) |

Data per check: unique dependency versions with a Scorecard result that include the check (a missing or -1 check counts as no data, never as weak):

| Check | With data |
|---|---|
| Binary-Artifacts | 1744 of 1745 (100%) |
| Branch-Protection | 1262 of 1745 (72%) |
| CI-Tests | 38 of 1745 (2%) |
| CII-Best-Practices | 1745 of 1745 (100%) |
| Code-Review | 1745 of 1745 (100%) |
| Contributors | 38 of 1745 (2%) |
| Dangerous-Workflow | 1463 of 1745 (84%) |
| Dependency-Update-Tool | 38 of 1745 (2%) |
| Fuzzing | 1745 of 1745 (100%) |
| License | 1745 of 1745 (100%) |
| Maintained | 1745 of 1745 (100%) |
| Packaging | 235 of 1745 (13%) |
| Pinned-Dependencies | 1466 of 1745 (84%) |
| SAST | 1680 of 1745 (96%) |
| Security-Policy | 1745 of 1745 (100%) |
| Signed-Releases | 61 of 1745 (3%) |
| Token-Permissions | 1463 of 1745 (84%) |
| Vulnerabilities | 38 of 1745 (2%) |

Agreement with "Overall score < 4": Jaccard overlap of the weak packages each definition flags (1 = the same packages, 0 = no overlap):

| Definition | Weak packages flagged | Overlap with overall < 4 |
|---|---|---|
| Overall score < 1 | 0 | 0.00 |
| Overall score < 2 | 16 | 0.23 |
| Overall score < 3 | 39 | 0.56 |
| Overall score < 5 | 99 | 0.71 |
| Overall score < 6 | 132 | 0.53 |
| Overall score < 7 | 155 | 0.45 |
| Overall score < 8 | 231 | 0.30 |
| Overall score < 9 | 242 | 0.29 |
| Binary-Artifacts low (0-4) | 16 | 0.21 |
| Branch-Protection low (0-4) | 126 | 0.43 |
| CI-Tests low (0-4) | 7 | 0.00 |
| CII-Best-Practices low (0-4) | 235 | 0.30 |
| Code-Review low (0-4) | 135 | 0.51 |
| Contributors low (0-4) | 0 | 0.00 |
| Dangerous-Workflow low (0-4) | 0 | 0.00 |
| Dependency-Update-Tool low (0-4) | 0 | 0.00 |
| Fuzzing low (0-4) | 189 | 0.36 |
| License low (0-4) | 7 | 0.03 |
| Maintained low (0-4) | 103 | 0.65 |
| Packaging low (0-4) | 0 | 0.00 |
| Pinned-Dependencies low (0-4) | 96 | 0.25 |
| SAST low (0-4) | 146 | 0.48 |
| Security-Policy low (0-4) | 70 | 0.39 |
| Signed-Releases low (0-4) | 28 | 0.00 |
| Token-Permissions low (0-4) | 134 | 0.21 |
| Vulnerabilities low (0-4) | 4 | 0.00 |
| Known OSV vulnerability in the used version | 3 | 0.00 |
| Overall < 4 OR known OSV vulnerability | 73 | 0.96 |
