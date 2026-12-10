import os
import tempfile
import unittest

os.environ.setdefault("BEAR_CACHE", tempfile.mkdtemp())

import thresholds as t


def dep(score=None, checks=None, vulns=()):
    card = None if score is None else {"score": score, "checks": checks or {}}
    return {"scorecard": card, "vulns": list(vulns)}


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
