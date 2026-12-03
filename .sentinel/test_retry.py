import unittest
import retry


class RetryPolicy(unittest.TestCase):
    def test_should_retry(self):
        self.assertTrue(retry.should_retry(network_error=True))
        for s in (429, 500, 502, 503, 504):
            self.assertTrue(retry.should_retry(s), s)
        for s in (None, 200, 301, 400, 401, 403, 404):
            self.assertFalse(retry.should_retry(s), s)

    def test_backoff_grows_and_is_capped(self):
        z = lambda: 0.0
        self.assertEqual([retry.delay_seconds(a, rng=z) for a in (1, 2, 3)], [2.0, 4.0, 8.0])
        self.assertEqual(retry.delay_seconds(10, rng=z), retry.CAP_SECONDS)

    def test_retry_after(self):
        self.assertEqual(retry.delay_seconds(1, "5"), 5.0)
        self.assertEqual(retry.delay_seconds(1, "999"), retry.CAP_SECONDS)
        self.assertGreaterEqual(retry.delay_seconds(1, "junk", rng=lambda: 0.0), 2.0)


if __name__ == "__main__":
    unittest.main()
