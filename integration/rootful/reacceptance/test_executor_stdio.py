"""Regress the distinction between identified pipes and an exhaustive FD inventory."""

import unittest

from executor_stdio import holder


class DescriptorInventoryTests(unittest.TestCase):
    def test_closing_slot_preserves_positive_observation_only(self):
        proc = {"fds": 2, "open_fd_objects": [{"dev": 1, "inode": 7}]}
        self.assertEqual(holder(proc, [(1, 7)], complete=False), [1])
        with self.assertRaisesRegex(ValueError, "incomplete descriptor inventory"):
            holder(proc, [(1, 8)])

    def test_complete_inventory_distinguishes_duplicate_and_missing_pipes(self):
        proc = {"fds": 2, "open_fd_objects": [{"dev": 1, "inode": 7}, {"dev": 1, "inode": 7}]}
        self.assertEqual(holder(proc, [(1, 7), (1, 8)]), [2, 0])

    def test_extra_identity_is_invalid_even_for_positive_observation(self):
        proc = {"fds": 0, "open_fd_objects": [{"dev": 1, "inode": 7}]}
        with self.assertRaisesRegex(ValueError, "more descriptor identities"):
            holder(proc, [(1, 7)], complete=False)
