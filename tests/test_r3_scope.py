"""r3_lab_infra: lab defaults among d09 internal hosts / addresses are kept; the rest keeps its mask."""
import unittest

from gateway import registry
from gateway.components.r3_scope import lab_reason
from gateway.pipeline import Candidate, Context


def run(kind, value, reason, params=None, decision="mask"):
    registry.load_components()
    feats = {"d09_reason": reason} if reason is not None else {}
    c = Candidate(file="a.txt", start=0, end=len(value), value=value, kind=kind, decision=decision, features=feats)
    ctx = Context(None, {"a.txt": value}, {"threshold": 0.7})
    out = registry.get("r3_lab_infra")(ctx, [c], params or {})
    return out[0]


class R3LabInfraTest(unittest.TestCase):
    def assertKept(self, c):
        self.assertEqual(c.decision, "keep")
        self.assertTrue(c.features.get("r3_scope"))

    def assertUntouched(self, c):
        self.assertEqual(c.decision, "mask")
        self.assertNotIn("r3_scope", c.features)

    def test_drop_reasons_hosts_kept(self):
        for reason in ("qualified-label", "propagated"):
            c = run("internal_host", "box7.example.lan", reason)
            self.assertKept(c)
            self.assertEqual(c.features["r3_scope"], reason)

    def test_lab_tld_only_without_other_evidence(self):
        c = run("internal_host", "studio.widgetlab.local", "internal-tld")
        self.assertKept(c)
        self.assertEqual(c.features["r3_scope"], "lab-tld")
        # other internal pseudo-TLDs, internal labels and service-shaped names keep their mask
        for host in ("box7.example.lan", "warden.example.internal", "studio.corp.widgetlab.local",
                     "vault-03.widgetlab.local", "db-replica.widgetlab.local"):
            self.assertUntouched(run("internal_host", host, "internal-tld"))
        self.assertKept(run("internal_host", "box7.example.lan", "internal-tld", {"lab_tlds": ["lan"]}))

    def test_other_host_reasons_untouched(self):
        for reason in ("policy-zone", "service-label", "cloud-private", "internal-label"):
            self.assertUntouched(run("internal_host", "box7.example.lan", reason))

    def test_home_net_kept(self):
        self.assertUntouched(run("internal_ip", "192.168.41.77", "private"))
        c = run("internal_ip", "192.168.41.77", "private", {"lab_nets": ["192.168.0.0/16"]})
        self.assertKept(c)
        self.assertEqual(c.features["r3_scope"], "lab-net")

    def test_ordinary_private_untouched(self):
        for ip in ("10.23.45.67", "172.16.8.9", "172.31.200.17"):
            self.assertUntouched(run("internal_ip", ip, "private"))

    def test_edge_octets_kept(self):
        for ip in ("10.23.45.0", "10.23.45.1", "172.20.8.254", "172.20.8.255"):
            c = run("internal_ip", ip, "private")
            self.assertKept(c)
            self.assertEqual(c.features["r3_scope"], "edge-address")

    def test_cidr(self):
        self.assertUntouched(run("internal_ip", "10.20.30.0/24", "private"))
        self.assertUntouched(run("internal_ip", "192.168.7.0/24", "private"))
        self.assertKept(run("internal_ip", "192.168.7.0/24", "private", {"lab_nets": ["192.168.0.0/16"]}))

    def test_loopback(self):
        c = run("internal_ip", "127.0.0.1", "policy-internal")
        self.assertKept(c)
        self.assertEqual(c.features["r3_scope"], "loopback")
        self.assertUntouched(run("internal_ip", "127.0.0.1", "policy-internal", {"loopback": False}))

    def test_blocked_and_context_reasons_untouched(self):
        for reason in ("policy-block", "public-int-ctx"):
            self.assertUntouched(run("internal_ip", "10.23.45.1", reason))

    def test_other_kinds_and_missing_reason_untouched(self):
        self.assertUntouched(run("password", "box7.example.lan", "internal-tld"))
        self.assertUntouched(run("email", "192.168.41.77", "private"))
        self.assertUntouched(run("internal_host", "box7.example.lan", None))
        self.assertUntouched(run("internal_ip", "192.168.41.77", ""))

    def test_params_override(self):
        self.assertUntouched(run("internal_host", "box7.example.lan", "internal-tld", {"drop_reasons": []}))
        self.assertUntouched(run("internal_ip", "192.168.5.20", "private", {"lab_nets": []}))
        self.assertKept(run("internal_ip", "10.1.2.3", "private", {"edge_octets": [3]}))

    def test_already_kept_not_relabelled(self):
        c = run("internal_host", "box7.example.lan", "internal-tld", decision="keep")
        self.assertNotIn("r3_scope", c.features)

    def test_lab_reason_helper(self):
        args = (("internal-tld",), [], {1}, True)
        self.assertEqual(lab_reason("internal_host", "h.lan", "internal-tld", *args), "internal-tld")
        self.assertEqual(lab_reason("internal_host", "h.lan", "policy-zone", *args), "")
        self.assertEqual(lab_reason("internal_ip", "not-an-ip", "private", *args), "")


if __name__ == "__main__":
    unittest.main()
