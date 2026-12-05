import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location("borrow_closure", Path(__file__).with_name("borrow_closure.py"))
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class BorrowClosureTest(unittest.TestCase):
    def analyze(self, calls, lost=0, census=0, samples=None):
        records = []
        for tid, name, phase, value in calls:
            rec = dict(seq=len(records)+1, tgid=4, tid=tid, call=name, phase=phase)
            rec["args" if phase == "enter" else "return"] = value
            records.append(rec)
        scope = dict(schema=1, tgid=4, vcpu=1, original_verified=True, lost=lost, recorded=len(records),
                     private_table_at_seq=census, pid_wrap_excluded=True)
        if samples is not None:
            scope["private_table_samples"] = samples
        return audit.analyze(scope, records)["acquisitions"]

    def pair(self, name, args, rc, tid=4):
        return [(tid, name, "enter", args), (tid, name, "exit", rc)]

    def test_reuse_starts_a_distinct_generation(self):
        b = self.pair("pidfd_getfd", [22, 4, 0], 7)
        c = self.pair("close", [7], 0)
        rows = self.analyze(b+c+b+c)
        self.assertEqual([(row["acquire_enter"], row["close_exit"]) for row in rows], [(1, 4), (5, 8)])

    def test_ambiguous_or_missing_closes_remain_unknown(self):
        b = self.pair("pidfd_getfd", [22, 4, 0], 7)
        c = self.pair("close", [7], 0)
        for extra in [self.pair("dup3", [5, 7, 0], 7), self.pair("close_range", [5, 9, 0], 0),
                      self.pair("clone3", [], 60), self.pair("execve", [], 0),
                      self.pair("unshare", [audit.CLONE_FILES], 0), self.pair("close", [7], 0, 8)]:
            with self.subTest(extra=extra):
                self.assertEqual(self.analyze(b+extra+c)[0]["state"], "unknown")
        self.assertEqual(self.analyze(b+c, lost=1)[0]["reason"], "event loss")
        self.assertEqual(self.analyze(b+c[:1])[0]["state"], "unknown")
        self.assertEqual(self.analyze(b)[0]["state"], "unknown")

    def test_close_starting_before_borrow_return_stays_unknown(self):
        b = self.pair("pidfd_getfd", [22, 4, 0], 7)
        c = self.pair("close", [7], 0, 8)
        rows = self.analyze([b[0], c[0], b[1], c[1]])
        self.assertEqual(rows[0]["state"], "unknown")

    def test_same_thread_close_without_a_table_baseline_is_observation_only(self):
        b = self.pair("pidfd_getfd", [22, 4, 0], 7)
        c = self.pair("close", [7], 0)
        for census in (None, 2):
            row, = self.analyze(b+c, census=census)
            self.assertEqual(row["state"], "unknown")
            self.assertEqual(row["observed_close_return"], 0)

    def test_new_exec_before_acquisition_reestablishes_the_table(self):
        b = self.pair("pidfd_getfd", [22, 4, 0], 7)
        c = self.pair("close", [7], 0)
        uncertain = self.pair("clone3", [], 25)
        row, = self.analyze(uncertain + self.pair("execve", [], 0) + b + c, census=None)
        self.assertEqual(row["state"], "observed_same_thread_close")

    def test_mixed_process_and_discontinuous_scope_are_rejected(self):
        scope = dict(schema=1, vcpu=1, tgid=4, recorded=1, lost=0, original_verified=True)
        for seq, tgid in [(1, 5), (2, 4)]:
            with self.assertRaises(ValueError):
                audit.analyze(scope, [dict(seq=seq, tgid=tgid, tid=4, call="close",
                                           phase="enter", args=[7])])

    def test_failed_acquisition_and_unrelated_overwrite(self):
        b = self.pair("pidfd_getfd", [22, 4, 0], 7)
        rows = self.analyze(self.pair("pidfd_getfd", [22, 4, 0], -1)+b
                            + self.pair("dup2", [7, 7], 7)+self.pair("close", [7], 0))
        self.assertEqual([r["state"] for r in rows], ["acquisition_failed", "observed_same_thread_close"])

    def test_census_requires_both_threads_and_no_later_change(self):
        seen = self.pair("fcntl", [10, 3], 0) + self.pair("fcntl", [10, 3], 0, 8)
        borrow = self.pair("pidfd_getfd", [22, 4, 0], 7)
        close = self.pair("close", [7], 0, 8)
        row, = self.analyze(seen + borrow + close, census=4, samples=[0, 4])
        self.assertEqual((row["state"], row["table_established_at"]), ("observed_shared_table_close", 4))
        for changes in [self.pair("clone", [audit.CLONE_THREAD], 11),
                        self.pair("clone", [audit.CLONE_FILES], 11),
                        self.pair("clone3", [], 11), self.pair("execve", [], 0),
                        self.pair("unshare", [audit.CLONE_FILES], 0)]:
            with self.subTest(changes=changes):
                row, = self.analyze(seen + changes + borrow + close, census=4, samples=[4])
                self.assertEqual(row["state"], "unknown")
        row, = self.analyze(seen[:2] + borrow + close, census=2, samples=[2])
        self.assertEqual(row["state"], "unknown")

    def test_prior_census_reestablishes_table_and_later_samples_do_not_repair_history(self):
        events = (self.pair("clone3", [], 11) + self.pair("pidfd_getfd", [22, 4, 0], 7)
                  + self.pair("close", [7], 0))
        row, = self.analyze(events, census=6, samples=[0, 2, 6])
        self.assertEqual((row["state"], row["table_established_at"]), ("observed_same_thread_close", 2))
        row, = self.analyze(events, census=6, samples=[0, 6])
        self.assertEqual(row["state"], "unknown")
        for census, samples in [(6, [2, 1, 6]), (6, [-3, 6]), (7, [7]), (6, [True, 6]),
                                (2, [6]), (2, [2, 2])]:
            with self.subTest(samples=samples), self.assertRaises(ValueError):
                self.analyze(events, census=census, samples=samples)

    def test_duplication_reusing_a_returned_slot_is_ambiguous(self):
        borrow = self.pair("pidfd_getfd", [22, 4, 0], 7)
        close = self.pair("close", [7], 0)
        for call in [self.pair("dup", [8], 7), self.pair("fcntl", [8, 0], 7),
                     self.pair("fcntl", [8, 1030], 7)]:
            with self.subTest(call=call):
                self.assertEqual(self.analyze(borrow + call + close)[0]["state"], "unknown")


if __name__ == "__main__":
    unittest.main()
