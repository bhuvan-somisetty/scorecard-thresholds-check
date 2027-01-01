import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("BEAR_CACHE", tempfile.mkdtemp())

import thresholds as t


def dep(score=None, checks=None, vulns=()):
    card = None if score is None else {"score": score, "checks": checks or {}}
    return {"scorecard": card, "vulns": list(vulns)}


class ScorecardCasingTest(unittest.TestCase):
    def test_retries_with_the_casing_deps_dev_reports(self):
        responses = {
            "https://api.securityscorecards.dev/projects/github.com/burntsushi/bstr": None,
            "https://api.deps.dev/v3/projects/github.com%2Fburntsushi%2Fbstr":
                {"scorecard": {"repository": {"name": "github.com/BurntSushi/bstr"}}},
            "https://api.securityscorecards.dev/projects/github.com/BurntSushi/bstr":
                {"score": 6.1, "checks": [{"name": "Maintained", "score": 10}]},
        }
        with mock.patch.object(t, "get_json", side_effect=lambda url, data=None, **kw: responses.get(url)):
            card = t.scorecard("github.com/burntsushi/bstr")
        self.assertEqual(card["score"], 6.1)
        self.assertEqual(card["checks"], {"Maintained": 10})

    def test_missing_stays_missing(self):
        with mock.patch.object(t, "get_json", return_value=None):
            self.assertIsNone(t.scorecard("github.com/x/y"))


    def test_asks_with_the_deps_dev_casing_first(self):
        import datetime
        responses = {
            "https://api.deps.dev/v3/projects/github.com%2Fmicrosoft%2Ftslib":
                {"scorecard": {"repository": {"name": "github.com/Microsoft/tslib"}}},
            "https://api.securityscorecards.dev/projects/github.com/microsoft/tslib":
                {"score": 5.5, "date": "2022-08-15", "checks": []},
            "https://api.securityscorecards.dev/projects/github.com/Microsoft/tslib":
                {"score": 8.1, "date": "2026-11-30", "checks": []},
        }
        with mock.patch.object(t, "get_json", side_effect=lambda url, data=None, **kw: responses.get(url)):
            card = t.scorecard("github.com/microsoft/tslib", today=datetime.date(2026, 12, 11))
        self.assertEqual(card["score"], 8.1)

    def test_old_result_counts_as_no_data(self):
        import datetime
        old = {"score": 5.5, "date": "2022-08-15", "checks": []}
        with mock.patch.object(t, "get_json", side_effect=lambda url, data=None, **kw: old if "securityscorecards" in url else None):
            self.assertIsNone(t.scorecard("github.com/a/b", today=datetime.date(2026, 12, 11)))
        self.assertIn("github.com/a/b", t.STALE)


class Retry404Test(unittest.TestCase):
    def test_wrong_404_is_retried_with_a_new_query_string(self):
        url = "https://api.securityscorecards.dev/projects/github.com/retry/hit"
        with mock.patch.object(t, "_fetch", side_effect=[None, None, {"score": 6.0}]) as f:
            self.assertEqual(t.get_json(url, tries_404=10), {"score": 6.0})
        asked = [c.args[0] for c in f.call_args_list]
        self.assertEqual(len(asked), 3)
        self.assertEqual(len(set(asked)), 3)
        self.assertTrue(all(a.startswith(url + "?nocache=") for a in asked))

    def test_missing_after_every_try_is_not_cached(self):
        url = "https://api.securityscorecards.dev/projects/github.com/retry/miss"
        with mock.patch.object(t, "_fetch", return_value=None) as f:
            self.assertIsNone(t.get_json(url, tries_404=10))
            self.assertIsNone(t.get_json(url, tries_404=10))
        self.assertEqual(f.call_count, 20)

    def test_404_cached_by_an_older_run_is_asked_again(self):
        import hashlib
        import json
        url = "https://api.securityscorecards.dev/projects/github.com/retry/old-miss"
        with open(os.path.join(t.CACHE, hashlib.sha256(url.encode()).hexdigest() + ".json"), "w") as fh:
            json.dump(None, fh)
        with mock.patch.object(t, "_fetch", return_value={"score": 7.3}):
            self.assertEqual(t.get_json(url, tries_404=10), {"score": 7.3})


class OldNameTest(unittest.TestCase):
    DEPS = "https://api.deps.dev/v3/systems/NPM/packages/react"

    def responses(self, redirect_to):
        link = lambda repo: {"links": [{"label": "SOURCE_REPO", "url": f"git+https://{repo}.git"}]}
        return {
            self.DEPS: {"versions": [{"versionKey": {"version": "0.14.0"}, "publishedAt": "2015-10-07"},
                                     {"versionKey": {"version": "19.1.10"}, "publishedAt": "2026-11-20"}]},
            self.DEPS + "/versions/0.14.0": link("github.com/facebook/react"),
            self.DEPS + "/versions/19.1.10": link("github.com/react/react"),
            "https://api.github.com/repos/facebook/react": {"full_name": redirect_to},
            "https://api.securityscorecards.dev/projects/github.com/facebook/react":
                {"score": 7.3, "date": "2026-12-14", "checks": []},
        }

    def test_score_found_under_the_name_github_redirects(self):
        import datetime
        responses = self.responses("react/react")
        with mock.patch.object(t, "get_json", side_effect=lambda url, data=None, **kw: responses.get(url)),                 mock.patch.object(t, "RUN_DATE", datetime.date(2026, 12, 11)):
            card = t.scorecard_by_old_name("github.com/react/react", {("NPM", "react")})
        self.assertEqual(card["score"], 7.3)
        self.assertEqual(t.OLD_NAMES["github.com/react/react"], "github.com/facebook/react")

    def test_old_name_of_another_repo_is_not_used(self):
        responses = self.responses("someone/else")
        with mock.patch.object(t, "get_json", side_effect=lambda url, data=None, **kw: responses.get(url)):
            self.assertIsNone(t.scorecard_by_old_name("github.com/react/react", {("NPM", "react")}))

    def test_fills_roots_and_dependencies_but_not_stale_repos(self):
        card = {"score": 7.3, "checks": {}}
        roots = [{"system": "NPM", "name": "react", "repo": "github.com/react/react", "scorecard": None}]
        info = {("NPM", "react-dom", "19.1.10"): {"repo": "github.com/react/react", "scorecard": None},
                ("NPM", "old", "1.0.0"): {"repo": "github.com/old/old", "scorecard": None}}
        t.STALE.add("github.com/old/old")
        with mock.patch.object(t, "scorecard_by_old_name", return_value=card) as f:
            t.fill_old_names(roots, info)
        self.assertEqual([c.args[0] for c in f.call_args_list], ["github.com/react/react"])
        self.assertEqual(roots[0]["scorecard"], card)
        self.assertEqual(info[("NPM", "react-dom", "19.1.10")]["scorecard"], card)
        self.assertIsNone(info[("NPM", "old", "1.0.0")]["scorecard"])


class WilsonTest(unittest.TestCase):
    def test_bounds_hold_the_point_estimate(self):
        lo, hi = t.wilson(6, 12)
        self.assertLess(lo, 0.5)
        self.assertGreater(hi, 0.5)

    def test_empty_sample(self):
        self.assertEqual(t.wilson(0, 0), (0.0, 0.0))

    def test_all_hits_stays_within_one(self):
        lo, hi = t.wilson(10, 10)
        self.assertLessEqual(hi, 1.0)
        self.assertGreater(lo, 0.6)


class PctTest(unittest.TestCase):
    def test_rounds_half_up_like_the_page(self):
        self.assertEqual(t.pct(0.625), 63)
        self.assertEqual(t.pct(0.179), 18)


class JaccardTest(unittest.TestCase):
    def test_same_and_disjoint(self):
        self.assertEqual(t.jaccard({"a"}, {"a"}), 1.0)
        self.assertEqual(t.jaccard({"a"}, {"b"}), 0.0)
        self.assertEqual(t.jaccard(set(), set()), 1.0)


class DefinitionsTest(unittest.TestCase):
    def setUp(self):
        self.defs = {label: f for _, label, f in t.make_defs(["Maintained", "Code-Review"])}

    def test_overall_threshold(self):
        f = self.defs["Overall score < 4"]
        self.assertTrue(f(dep(3.9)))
        self.assertFalse(f(dep(4.0)))
        self.assertIsNone(f(dep()))

    def test_single_check_low_is_zero_to_four(self):
        f = self.defs["Maintained low (0-4)"]
        self.assertTrue(f(dep(8, {"Maintained": 4})))
        self.assertFalse(f(dep(8, {"Maintained": 5})))

    def test_inconclusive_check_is_no_data(self):
        f = self.defs["Code-Review low (0-4)"]
        self.assertIsNone(f(dep(8, {"Code-Review": -1})))
        self.assertIsNone(f(dep(8, {})))

    def test_osv_counts_without_scorecard(self):
        f = self.defs["Known OSV vulnerability in the used version"]
        self.assertTrue(f(dep(vulns=["GHSA-xxxx"])))
        self.assertFalse(f(dep(9)))

    def test_combined(self):
        f = self.defs["Overall < 4 OR known OSV vulnerability"]
        self.assertTrue(f(dep(9, vulns=["OSV-1"])))
        self.assertTrue(f(dep(2)))
        self.assertFalse(f(dep(9)))
        self.assertIsNone(f(dep()))


class EvaluateTest(unittest.TestCase):
    def test_counts_roots_and_flags_packages(self):
        info = {("NPM", "weak", "1"): dep(2), ("NPM", "fine", "1"): dep(9)}
        roots = [
            {"system": "NPM", "name": "a", "scorecard": {"score": 8}, "deps": [("weak", "1", "DIRECT")]},
            {"system": "NPM", "name": "b", "scorecard": {"score": 8}, "deps": [("fine", "1", "DIRECT")]},
            {"system": "NPM", "name": "c", "scorecard": {"score": 3}, "deps": [("weak", "1", "DIRECT")]},
        ]
        well, results, flagged = t.evaluate(roots, info, [])
        self.assertEqual(len(well), 2)
        row = next(r for r in results if r["definition"] == "Overall score < 4" and r["ecosystem"] == "ALL")
        self.assertEqual((row["roots_with_weak_dependency"], row["well_scored_roots"]), (1, 2))
        self.assertEqual(flagged["Overall score < 4"], {"NPM/weak"})


if __name__ == "__main__":
    unittest.main()
