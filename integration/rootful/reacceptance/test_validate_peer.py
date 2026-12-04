"""Independent event-order controls; no VM, subprocess, privilege, or network."""
import json
import sys
import unittest

sys.dont_write_bytecode = True

from validate import check_go_stream


class GoStreamOrderPeerTests(unittest.TestCase):
    """Pin completed test lifetimes rather than accepting matching event counts."""

    def check(self, records):
        """Encode only the selected package and top-level test for this fixture."""
        events = []
        for action, name in records:
            event = {"Action": action, "Package": "peer/package"}
            if name is not None:
                event["Test"] = name
            events.append(event)
        raw = b"".join(json.dumps(event).encode() + b"\n" for event in events)
        return check_go_stream(raw, "peer/package", "TestPeer")

    def test_parallel_subtests_remain_valid(self):
        """Pause/continue interleaving preserves two complete child lifetimes."""
        result = self.check([
            ("start", None), ("run", "TestPeer"),
            ("run", "TestPeer/a"), ("pause", "TestPeer/a"),
            ("run", "TestPeer/b"), ("pause", "TestPeer/b"),
            ("cont", "TestPeer/b"), ("pass", "TestPeer/b"),
            ("cont", "TestPeer/a"), ("pass", "TestPeer/a"),
            ("pass", "TestPeer"), ("pass", None),
        ])
        self.assertEqual(result["tests_including_subtests"], 3)

    def test_slash_in_subtest_name_remains_valid(self):
        """A slash in t.Run's name does not imply another intermediate test."""
        result = self.check([
            ("start", None), ("run", "TestPeer"),
            ("run", "TestPeer/slash/name"),
            ("pass", "TestPeer/slash/name"),
            ("pass", "TestPeer"), ("pass", None),
        ])
        self.assertEqual(result["tests_including_subtests"], 2)

    def test_reordered_lifetimes_are_rejected(self):
        """Equal run/pass counts cannot excuse impossible package/test ordering."""
        cases = {
            "pass before run": [
                ("start", None), ("pass", "TestPeer"),
                ("run", "TestPeer"), ("pass", None),
            ],
            "package start after test": [
                ("run", "TestPeer"), ("start", None),
                ("pass", "TestPeer"), ("pass", None),
            ],
            "child before top": [
                ("start", None), ("run", "TestPeer/a"),
                ("run", "TestPeer"), ("pass", "TestPeer/a"),
                ("pass", "TestPeer"), ("pass", None),
            ],
            "parent ends before child": [
                ("start", None), ("run", "TestPeer"),
                ("run", "TestPeer/a"), ("pass", "TestPeer"),
                ("pass", "TestPeer/a"), ("pass", None),
            ],
            "continue without pause": [
                ("start", None), ("run", "TestPeer"),
                ("cont", "TestPeer"), ("pass", "TestPeer"),
                ("pass", None),
            ],
            "pass while paused": [
                ("start", None), ("run", "TestPeer"),
                ("pause", "TestPeer"), ("pass", "TestPeer"),
                ("pass", None),
            ],
        }
        for name, events in cases.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.check(events)


if __name__ == "__main__":
    unittest.main()
