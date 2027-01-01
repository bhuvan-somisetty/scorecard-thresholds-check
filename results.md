# Thresholds check: results

- Roots: 140 (CARGO 44, NPM 47, PYPI 49); well-scored (overall >= 7): 33 (CARGO 2, NPM 12, PYPI 19)
- Dependency versions (direct + transitive): 4360 counted per root, 2128 unique
- Unique dependency versions with a Scorecard result: CARGO 569 of 716 (79%), NPM 1141 of 1277 (89%), PYPI 102 of 135 (76%)
- Scorecard results older than 90 days, counted as no data: 17 repositories
- Repos whose Scorecard result was found under an old name GitHub redirects: 21

Share of well-scored roots with at least one weak dependency (95% Wilson interval):

| Definition | CARGO | NPM | PYPI | All |
|---|---|---|---|---|
| Overall score < 1 | 0% (0-66) | 0% (0-24) | 0% (0-17) | 0% (0-10) |
| Overall score < 2 | 0% (0-66) | 17% (5-45) | 0% (0-17) | 6% (2-20) |
| Overall score < 3 | 50% (10-91) | 42% (19-68) | 0% (0-17) | 18% (9-34) |
| Overall score < 4 | 50% (10-91) | 50% (25-75) | 16% (6-38) | 30% (17-47) |
| Overall score < 5 | 50% (10-91) | 50% (25-75) | 32% (15-54) | 39% (25-56) |
| Overall score < 6 | 50% (10-91) | 50% (25-75) | 47% (27-68) | 49% (33-65) |
| Overall score < 7 | 50% (10-91) | 50% (25-75) | 58% (36-77) | 55% (38-70) |
| Overall score < 8 | 100% (34-100) | 67% (39-86) | 58% (36-77) | 64% (47-78) |
| Overall score < 9 | 100% (34-100) | 67% (39-86) | 68% (46-85) | 70% (53-83) |
| Binary-Artifacts low (0-4) | 0% (0-66) | 8% (2-35) | 32% (15-54) | 21% (11-38) |
| Branch-Protection low (0-4) | 50% (10-91) | 50% (25-75) | 63% (41-81) | 58% (41-73) |
| CI-Tests low (0-4) | 0% (0-66) | 17% (5-45) | 5% (1-25) | 9% (3-24) |
| CII-Best-Practices low (0-4) | 100% (34-100) | 67% (39-86) | 68% (46-85) | 70% (53-83) |
| Code-Review low (0-4) | 50% (10-91) | 50% (25-75) | 53% (32-73) | 52% (35-68) |
| Contributors low (0-4) | 0% (0-66) | 0% (0-24) | 0% (0-17) | 0% (0-10) |
| Dangerous-Workflow low (0-4) | 0% (0-66) | 0% (0-24) | 0% (0-17) | 0% (0-10) |
| Dependency-Update-Tool low (0-4) | 0% (0-66) | 0% (0-24) | 0% (0-17) | 0% (0-10) |
| Fuzzing low (0-4) | 50% (10-91) | 58% (32-81) | 58% (36-77) | 58% (41-73) |
| License low (0-4) | 0% (0-66) | 17% (5-45) | 5% (1-25) | 9% (3-24) |
| Maintained low (0-4) | 50% (10-91) | 50% (25-75) | 37% (19-59) | 42% (27-59) |
| Packaging low (0-4) | 0% (0-66) | 0% (0-24) | 0% (0-17) | 0% (0-10) |
| Pinned-Dependencies low (0-4) | 50% (10-91) | 58% (32-81) | 58% (36-77) | 58% (41-73) |
| SAST low (0-4) | 100% (34-100) | 58% (32-81) | 58% (36-77) | 61% (44-75) |
| Security-Policy low (0-4) | 50% (10-91) | 50% (25-75) | 53% (32-73) | 52% (35-68) |
| Signed-Releases low (0-4) | 0% (0-66) | 8% (2-35) | 37% (19-59) | 24% (13-41) |
| Token-Permissions low (0-4) | 100% (34-100) | 58% (32-81) | 42% (23-64) | 52% (35-68) |
| Vulnerabilities low (0-4) | 0% (0-66) | 8% (2-35) | 5% (1-25) | 6% (2-20) |
| Known OSV vulnerability in the used version | 0% (0-66) | 25% (9-53) | 5% (1-25) | 12% (5-27) |
| Overall < 4 OR known OSV vulnerability | 50% (10-91) | 50% (25-75) | 16% (6-38) | 30% (17-47) |

Data per check: unique dependency versions with a Scorecard result that include the check (a missing or -1 check counts as no data, never as weak):

| Check | With data |
|---|---|
| Binary-Artifacts | 1811 of 1812 (100%) |
| Branch-Protection | 1323 of 1812 (73%) |
| CI-Tests | 38 of 1812 (2%) |
| CII-Best-Practices | 1812 of 1812 (100%) |
| Code-Review | 1812 of 1812 (100%) |
| Contributors | 38 of 1812 (2%) |
| Dangerous-Workflow | 1529 of 1812 (84%) |
| Dependency-Update-Tool | 38 of 1812 (2%) |
| Fuzzing | 1812 of 1812 (100%) |
| License | 1812 of 1812 (100%) |
| Maintained | 1812 of 1812 (100%) |
| Packaging | 243 of 1812 (13%) |
| Pinned-Dependencies | 1532 of 1812 (85%) |
| SAST | 1747 of 1812 (96%) |
| Security-Policy | 1812 of 1812 (100%) |
| Signed-Releases | 63 of 1812 (3%) |
| Token-Permissions | 1529 of 1812 (84%) |
| Vulnerabilities | 38 of 1812 (2%) |

Agreement with "Overall score < 4": Jaccard overlap of the weak packages each definition flags (1 = the same packages, 0 = no overlap):

| Definition | Weak packages flagged | Overlap with overall < 4 |
|---|---|---|
| Overall score < 1 | 0 | 0.00 |
| Overall score < 2 | 16 | 0.23 |
| Overall score < 3 | 39 | 0.55 |
| Overall score < 5 | 101 | 0.70 |
| Overall score < 6 | 136 | 0.52 |
| Overall score < 7 | 159 | 0.45 |
| Overall score < 8 | 236 | 0.30 |
| Overall score < 9 | 247 | 0.29 |
| Binary-Artifacts low (0-4) | 16 | 0.21 |
| Branch-Protection low (0-4) | 129 | 0.42 |
| CI-Tests low (0-4) | 7 | 0.00 |
| CII-Best-Practices low (0-4) | 240 | 0.30 |
| Code-Review low (0-4) | 139 | 0.50 |
| Contributors low (0-4) | 0 | 0.00 |
| Dangerous-Workflow low (0-4) | 0 | 0.00 |
| Dependency-Update-Tool low (0-4) | 0 | 0.00 |
| Fuzzing low (0-4) | 193 | 0.35 |
| License low (0-4) | 7 | 0.03 |
| Maintained low (0-4) | 104 | 0.65 |
| Packaging low (0-4) | 0 | 0.00 |
| Pinned-Dependencies low (0-4) | 100 | 0.25 |
| SAST low (0-4) | 150 | 0.47 |
| Security-Policy low (0-4) | 72 | 0.38 |
| Signed-Releases low (0-4) | 29 | 0.00 |
| Token-Permissions low (0-4) | 138 | 0.21 |
| Vulnerabilities low (0-4) | 4 | 0.00 |
| Known OSV vulnerability in the used version | 3 | 0.00 |
| Overall < 4 OR known OSV vulnerability | 74 | 0.96 |
