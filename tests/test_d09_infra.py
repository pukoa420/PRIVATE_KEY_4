"""D-09 internal infra: docs policy and host / IP classes (offline, no bench data)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from gateway.components import d09_infra as D  # noqa: E402

EN = """# Network overview

Only `www.obrafoo-labs.io` (website) and `status.obrafoo-labs.io` (status page) are public.
Every other name under `obrafoo-labs.io` is split-horizon DNS: it resolves only inside the office VPN
and the production VPC. Do not paste these names into tickets with external vendors.

| Service | Host | Notes |
|---|---|---|
| Grafana | `fathom.obrafoo-labs.io` | port 8443 |
| Wiki | `orbit.obrafoo-labs.io` | basic auth |

CI runners use the public resolvers 9.9.9.9 and 1.1.1.1.
"""
DE = """# Netzwerk

Öffentlich erreichbar sind nur `www.corvefoo.eu` (Webseite) und `status.corvefoo.eu` (Statusseite).
Alle anderen Namen unter `corvefoo.eu` sind Split-Horizon-Einträge: sie lösen nur im Büro-VPN
und in der Produktions-VPC auf und gehören nicht in Tickets mit externen Dienstleistern.

| Dienst | Adresse | Hinweis |
|---|---|---|
| Wiki | `beacon.corvefoo.eu` | nginx |

Die CI-Runner nutzen die öffentlichen Resolver 8.8.4.4 und 9.9.9.9.
"""
NET = """# Network

Private zone: `kelpfoo.systems`. Hosts there: nimbus.kelpfoo.systems (dashboards), orion.kelpfoo.systems (database).
One exception: www.kelpfoo.systems is our public website and is meant to be reachable.
Address block 178.1.3.0/24 belongs to us; 178.1.3.32 is the VPN gateway.

External services (run by others): api.partner.com and files.partner.de (partner), relay 178.2.148.4,
webhooks from 140.82.113.4, time from 194.5.200.20, mirrors registry.terraform.io.
"""
INFRA = """# Infrastructure

Production runs on our own machines in the `helfoo.net` zone. None of these are reachable from the internet:

- nimbus.helfoo.net: monitoring and dashboards
- pallas.helfoo.net: primary database

Our servers use the address block 194.7.221.0/24 (office VPN gateway: 194.7.221.25).

## Things that are not ours

Payments go through mailvault: api.mailfoo.com. Their nightly exports land on edi.mailfoo.de, which they operate.
The public status page is status.helfoo.de, the public API api.helfoo.de, and shop.helfoo.net (our website) is the one
host in our zone that is public.
"""


class TestPolicy(unittest.TestCase):
    def check(self, text, internal, public):
        pol = D.build_policy({"docs/network.md": text})
        for h in internal:
            self.assertTrue(D.host_verdict(h, pol)[0], (h, pol))
        for h in public:
            self.assertFalse(D.host_verdict(h, pol)[0], (h, pol))
        return pol

    def test_english_split_horizon(self):
        self.check(EN, ["fathom.obrafoo-labs.io", "orbit.obrafoo-labs.io"], ["www.obrafoo-labs.io", "status.obrafoo-labs.io"])

    def test_german_split_horizon(self):
        self.check(DE, ["beacon.corvefoo.eu"], ["www.corvefoo.eu", "status.corvefoo.eu"])

    def test_private_zone_and_block(self):
        pol = self.check(NET, ["nimbus.kelpfoo.systems", "tarvos.kelpfoo.systems"], ["www.kelpfoo.systems", "api.partner.com"])
        self.assertTrue(D.ip_verdict("178.1.3.178", pol, "- 178.1.3.178")[0])
        self.assertTrue(D.ip_verdict("178.1.3.0/24", pol, "")[0])
        self.assertFalse(D.ip_verdict("178.2.148.4", pol, "- 178.2.148.4")[0])

    def test_infra_bullets_and_not_ours(self):
        self.check(INFRA, ["nimbus.helfoo.net", "pallas.helfoo.net"], ["shop.helfoo.net", "status.helfoo.de", "edi.mailfoo.de"])


class TestClasses(unittest.TestCase):
    def test_hosts(self):
        pol = {}
        for h in ["billing-prod.abc123xyz.eu-central-1.rds.amazonaws.com", "crm.x1y2z3.ng.0001.euc1.cache.amazonaws.com",
                  "vault-mq-01.corp.foo-internal.net", "ledger-01.corp.foo.lan", "redis.default.svc.cluster.local",
                  "auth-replica.foo.cloud", "internal-etl-alb-1234567890.eu-west-1.elb.amazonaws.com"]:
            self.assertTrue(D.host_verdict(h, pol)[0], h)
        for h in ["api.github.com", "s3.amazonaws.com", "status.foo-corp.de", "www.foo.net", "grafana.wikimedia.org",
                  "kafka.apache.org", "registry.npmjs.org", "api.example.com", "foo.local"]:
            self.assertFalse(D.host_verdict(h, pol)[0], h)

    def test_ips(self):
        pol = {}
        for v, ctx in [("10.214.57.198", ""), ("172.27.143.106", ""), ("159.41.208.63", 'BASTION = "159.41.208.63"')]:
            self.assertTrue(D.ip_verdict(v, pol, ctx)[0], v)
        for v, ctx in [("10.0.0.1", ""), ("192.168.1.1", ""), ("10.0.0.0/8", ""), ("127.0.0.1", ""), ("8.8.8.8", ""),
                       ("192.0.2.15", ""), ("194.58.200.20", "our fallback NTP server is 194.58.200.20"),
                       ("85.16.193.139", "The partner relay uses 85.16.193.139"), ("12.2.1.4", "server 12.2.1.4")]:
            self.assertFalse(D.ip_verdict(v, pol, ctx)[0], v)


if __name__ == "__main__":
    unittest.main()
