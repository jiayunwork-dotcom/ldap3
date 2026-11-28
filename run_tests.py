#!/usr/bin/env python3
"""Run the secure_referrals offline test suite."""

import sys
import unittest

if __name__ == '__main__':
    loader = unittest.TestLoader()
    suite = loader.discover('secure_referrals/tests', top_level_dir='.')
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
