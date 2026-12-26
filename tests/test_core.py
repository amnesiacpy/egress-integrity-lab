import unittest
from egress_integrity.core import Policy, assess_probe, redact_probe, tokenize, valid_ip, redact_probe

class PolicyTests(unittest.TestCase):
    def test_expected_match_passes(self):
        p=Policy(expected_ipv4=("203.0.113.9",))
        self.assertEqual(assess_probe({"status":"answered","ip":"203.0.113.9"},p)[0],"pass")
    def test_unexpected_ip_fails(self):
        p=Policy(expected_ipv4=("203.0.113.9",))
        self.assertEqual(assess_probe({"status":"answered","ip":"198.51.100.2"},p)[0],"fail")
    def test_forbidden_wins(self):
        p=Policy(expected_ipv4=("198.51.100.2",),forbidden_ipv4=("198.51.100.2",))
        self.assertEqual(assess_probe({"status":"answered","ip":"198.51.100.2"},p)[0],"fail")
    def test_timeout_is_not_pass(self):
        p=Policy(expected_ipv4=("203.0.113.9",))
        self.assertEqual(assess_probe({"status":"unreachable"},p)[0],"inconclusive")
    def test_ipv6_absent_is_not_automatically_safe(self):
        p=Policy(forbid_ipv6=True)
        self.assertEqual(assess_probe({"status":"unreachable"},p,"ipv6")[0],"not_run")
    def test_ipv6_visible_fails_when_forbidden(self):
        p=Policy(forbid_ipv6=True)
        self.assertEqual(assess_probe({"status":"answered","ip":"2001:db8::1"},p,"ipv6")[0],"fail")
    def test_no_policy_is_inconclusive(self):
        p=Policy(require_ipv4=False)
        self.assertEqual(assess_probe({"status":"answered","ip":"203.0.113.9"},p)[0],"inconclusive")
    def test_invalid_ip_fails(self):
        p=Policy(expected_ipv4=("203.0.113.9",))
        self.assertEqual(assess_probe({"status":"answered","ip":"not-an-ip"},p)[0],"fail")
    def test_redaction_is_stable_and_salted(self):
        a=redact_probe({"status":"answered","ip":"203.0.113.9"},"salt")
        b=redact_probe({"status":"answered","ip":"203.0.113.9"},"salt")
        c=redact_probe({"status":"answered","ip":"203.0.113.9"},"other")
        self.assertEqual(a["ip"],b["ip"]); self.assertNotEqual(a["ip"],c["ip"]); self.assertNotIn("203.0.113.9",str(a))
    def test_reveal_is_explicit(self):
        self.assertEqual(redact_probe({"status":"answered","ip":"203.0.113.9"},"salt",True)["ip"],"203.0.113.9")
    def test_bad_policy_rejected(self):
        with self.assertRaises(ValueError): Policy.from_dict({"expected_ipv4":"not-a-list"})
        with self.assertRaises(ValueError): Policy.from_dict({"expected_ipv4":["bad"]})
    def test_redaction_does_not_invent_ip(self):
        self.assertNotIn("ip",redact_probe({"status":"unreachable"},"salt"))
if __name__=="__main__": unittest.main()
