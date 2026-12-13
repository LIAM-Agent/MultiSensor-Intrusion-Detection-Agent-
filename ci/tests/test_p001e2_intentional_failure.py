"""Temporary P0-01E.2 negative control. Do not merge."""

import unittest


class MainProtectionNegativeControl(unittest.TestCase):
    def test_intentional_required_check_failure(self):
        self.fail("P0-01E.2 intentional required-check failure")
