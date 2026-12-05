"""Test the lineage reader with synthetic integer sequences and no kernel dependencies."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("borrow_lineage", Path(__file__).with_name("borrow_lineage.py"))
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)


class BorrowLineageTest(unittest.TestCase):
    def fixture(self, *, parent=14, child=18, flags=0x10400, clone="clone", rc=5):
        entries = [
            (14, clone, "enter", [flags] if clone == "clone" else []), (14, clone, "exit", rc),
            (18, "clone", "exit", 0), (14, "pidfd_getfd", "enter", [22, 4, 0]),
            (14, "pidfd_getfd", "exit", 7), (18, "close", "enter", [7]), (18, "close", "exit", 0),
        ]
        events = []
        for seq, (tid, name, phase, value) in enumerate(entries, 1):
            row = dict(seq=seq, tgid=12, tid=tid, call=name, phase=phase)
            row["args" if phase == "enter" else "return"] = value
            events.append(row)
        scope = dict(schema=1, tgid=12, original_verified=True, original_exited=True, pid_wrap_excluded=True,
                     vcpu=1, lost=0, recorded=7, kernel_records=8, private_table_raw_samples=[4],
                     private_table_samples=[3], private_table_at_seq=3,
                     fork_tracepoint="sched/sched_process_fork.parent_pid,child_pid",
                     forks=[dict(raw_seq=2, after_syscalls=1, tgid=12, parent_tid=parent, child_tid=child)])
        return scope, events

    def test_kernel_identity_can_differ_from_parent_namespace_return(self):
        scope, events = self.fixture()
        evidence = reader.replay(scope, events)
        fork, = evidence["confirmed_kernel_forks"]
        self.assertEqual((fork["parent_tid"], fork["child_tid"], fork["parent_return"]), (14,18,5))
        self.assertEqual(evidence["observed_acquisitions"], reader.closure.analyze(scope, events)["acquisitions"])
        self.assertEqual(evidence["observed_acquisitions"][0]["state"], "observed_shared_table_close")

    def test_missing_shared_thread_creation_or_fork_identity_remains_unconfirmed(self):
        for kwargs in ({"flags":0x400}, {"flags":0x10000}, {"clone":"clone3"}, {"rc":-11}, {"parent":17}, {"child":19}):
            with self.subTest(kwargs=kwargs):
                scope, events = self.fixture(**kwargs)
                self.assertFalse(reader.replay(scope, events)["confirmed_kernel_forks"])
        scope, events = self.fixture()
        scope["forks"][0].update(raw_seq=3, after_syscalls=2)
        self.assertFalse(reader.replay(scope, events)["confirmed_kernel_forks"])

    def test_observed_lineage_cannot_repair_missing_prior_census(self):
        scope, events = self.fixture()
        scope.update(private_table_raw_samples=[8], private_table_samples=[7], private_table_at_seq=7)
        result = reader.replay(scope, events)
        self.assertEqual(len(result["confirmed_kernel_forks"]),1)
        self.assertEqual(result["observed_acquisitions"][0]["state"],"unknown")

    def test_inconsistent_record_order_or_count_and_duplicate_child_are_rejected(self):
        for field in ("raw_seq", "kernel_records", "census", "child", "tgid"):
            scope, events = self.fixture()
            if field == "raw_seq":
                scope["forks"][0]["raw_seq"] = 0
            elif field == "kernel_records":
                scope["kernel_records"] = 27
            elif field == "census":
                scope["private_table_raw_samples"] = [7]
            elif field == "child":
                scope["kernel_records"] += 1
                scope["forks"].append({**scope["forks"][0],"raw_seq":3})
            else:
                scope["forks"][0]["tgid"] = 22
            with self.subTest(field=field), self.assertRaises(ValueError):
                reader.replay(scope, events)

    def test_uncertain_lifetime_or_event_loss_prevents_lineage(self):
        for key, value in (("original_exited",False),("pid_wrap_excluded",False),("lost",1)):
            scope, events = self.fixture()
            scope[key] = value
            with self.subTest(key=key):
                self.assertFalse(reader.replay(scope, events)["confirmed_kernel_forks"])

    def test_receipt_checks_both_original_hashes_and_published_rows(self):
        scope, events = self.fixture()
        sb, eb = json.dumps(scope).encode(), json.dumps(events).encode()
        result = reader.replay(scope, events)
        receipt = dict(kernel_events=8, syscall_records=7, original_exited=True, lost=0, **result,
                       originals_sha256={"node-audit/borrow-scope.json":hashlib.sha256(sb).hexdigest(),
                                         "node-audit/borrow-events.json":hashlib.sha256(eb).hexdigest()})
        reader.check_receipt(result, scope, sb, eb, receipt)
        for field in ("kernel_events","confirmed_kernel_forks","observed_acquisitions","scope","events"):
            changed = copy.deepcopy(receipt)
            if field in ("scope","events"):
                changed["originals_sha256"]["node-audit/borrow-"+field+".json"] = "wrong"
            else:
                changed[field] = None
            with self.subTest(field=field), self.assertRaises(ValueError):
                reader.check_receipt(result, scope, sb, eb, changed)


if __name__ == "__main__":
    unittest.main()
