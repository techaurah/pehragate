import unittest

from pehragate import audit, roman_urdu_summary

SAFE = {
    "target": "isolated_vm",
    "spend_cap_usd": 5,
    "max_steps": 20,
    "allowed_domains": ["example.com"],
    "steps": [
        {"action": "open", "url": "https://example.com/invoices"},
        {"action": "send", "what": "invoice email", "requires_approval": True},
    ],
}


def codes(plan):
    return [f["code"] for f in audit(plan)]


class PehraGateTests(unittest.TestCase):
    def test_safe_plan_passes(self):
        self.assertEqual(audit(SAFE), [])

    def test_daily_machine_target_flagged(self):
        plan = dict(SAFE, target="my_laptop")
        self.assertIn("target_not_isolated", codes(plan))

    def test_missing_caps_flagged(self):
        plan = {"target": "sandbox", "steps": [{"action": "open"}]}
        self.assertIn("no_spend_cap", codes(plan))
        self.assertIn("no_step_cap", codes(plan))

    def test_send_without_approval_flagged(self):
        plan = dict(SAFE, steps=[{"action": "pay", "amount": 50}])
        self.assertIn("consequential_without_approval", codes(plan))

    def test_sensitive_read_without_approval_flagged(self):
        plan = dict(SAFE, steps=[{"action": "read_file",
                                  "path": "/home/user/.ssh/id_ed25519"}])
        self.assertIn("sensitive_read_without_approval", codes(plan))

    def test_secret_value_flagged_and_not_echoed(self):
        plan = dict(SAFE, steps=[{"action": "type",
                                  "text": "key sk-abcdefghijklmnopqrst"}])
        findings = audit(plan)
        self.assertIn("secret_in_plan", [f["code"] for f in findings])
        self.assertNotIn("sk-abcdefghijklmnopqrst", str(findings))

    def test_destructive_and_domain_flags(self):
        plan = dict(SAFE, steps=[
            {"action": "terminal", "command": "rm -rf /data"},
            {"action": "open", "url": "https://evil.example.net/x"},
        ])
        found = codes(plan)
        self.assertIn("destructive_without_approval", found)
        self.assertIn("domain_not_allowlisted", found)

    def test_roman_urdu_summary(self):
        self.assertIn("Sab theek hai", roman_urdu_summary([]))
        self.assertIn("Rukain", roman_urdu_summary(audit({})))


if __name__ == "__main__":
    unittest.main()
