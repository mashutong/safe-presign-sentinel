import unittest
from sentinel import AlertDedupStore, MultiRPCFailoverPool, analyze_safe_tx, format_telegram_card


class TestSafeSentinel(unittest.TestCase):
    def test_multi_rpc_failover_rotates_on_error(self):
        pool = MultiRPCFailoverPool([
            ("primary_down", "https://rpc1.local"),
            ("secondary_ok", "https://rpc2.local"),
        ])

        def fake_transport(url, payload):
            if "rpc1" in url:
                raise TimeoutError("429 rate limited")
            return {"jsonrpc": "2.0", "id": 1, "result": "0x14a123"}

        provider, res = pool.call("eth_blockNumber", [], transport=fake_transport)
        self.assertEqual(provider, "secondary_ok")
        self.assertEqual(res["result"], "0x14a123")
        self.assertEqual(pool.endpoints[0].failures, 1)

    def test_detects_critical_proxy_upgrade_and_delegatecall(self):
        tx = {
            "safeTxHash": "0x9b1f4c7e8a2d5f0134567890abcdef1234567890abcdef1234567890abcd77ef",
            "safe": "0x6f831234567890abcdef1234567890abcdef048c",
            "to": "0x1234567890abcdef1234567890abcdef123499aa",
            "value": "0",
            "operation": 1,
            "data": "0x4f1ef286000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        }
        risk = analyze_safe_tx(tx, chain="Arbitrum")
        self.assertEqual(risk.severity, "CRITICAL")
        self.assertIn("upgradeToAndCall", risk.decoded_function)
        card = format_telegram_card(risk, confirmations=2, threshold=4)
        self.assertIn("[CRITICAL]", card)
        self.assertIn("DELEGATECALL", card)
        self.assertIn("0x6f83...048c", card)

    def test_unlimited_approval_flagged_high(self):
        tx = {
            "safeTxHash": "0x1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
            "safe": "0x6f831234567890abcdef1234567890abcdef048c",
            "to": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
            "value": "0",
            "operation": 0,
            "data": "0x095ea7b30000000000000000000000001111111111111111111111111111111111111111ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        }
        risk = analyze_safe_tx(tx)
        self.assertEqual(risk.severity, "HIGH")
        self.assertTrue(any("UNLIMITED" in f for f in risk.flags))

    def test_dedup_store(self):
        store = AlertDedupStore(":memory:")
        self.assertTrue(store.should_alert("0xabc"))
        self.assertFalse(store.should_alert("0xabc"))


if __name__ == "__main__":
    unittest.main()
