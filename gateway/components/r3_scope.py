"""R3: scope of "internal infrastructure": lab defaults are not the company's own hosts.

`d09_infra` masks every host and address that could be internal. A few of its fallback rules also fire on
example material in fixtures, vendored docs and tutorials, which is not the repository owner's infrastructure:

  * a name under the link-local pseudo-TLD `.local` (mDNS, lab and tutorial setups) that nothing else vouches
    for: no statement in the repo's docs (those hosts carry a d09 policy reason and are never touched here),
    no internal label (`corp`, `int`, `prod-internal`, ...) and no service-shaped first label (`db-03`,
    `vault`, `auth-replica`, ...);
  * in a private block, the network, gateway and broadcast addresses (last octet 0, 1, 254, 255) and loopback:
    they name a subnet or a default route, not a server;
  * values d09 only masks by association (reasons `qualified-label`, `propagated`).

  r3_lab_infra    sets decision "keep" for such internal_host / internal_ip candidates
                  (features["r3_scope"] = why). Hosts and addresses the repo's own docs call internal, other
                  internal pseudo-TLDs (.internal, .lan, .corp, .intra, .priv), service-shaped names, cloud
                  private endpoints and addresses with a real host part keep their mask.

params:
  lab_tlds       pseudo-TLDs treated as lab defaults under the d09 reason "internal-tld" (default local)
  drop_reasons   d09 reasons that never mask on their own (default qualified-label, propagated)
  lab_nets       address blocks treated as lab defaults under the d09 reason "private" (default none)
  edge_octets    last octets of network / gateway / broadcast addresses (default 0, 1, 254, 255)
  loopback       keep 127.0.0.0/8 whatever the reason (default true)

Standard library only; lists are generic (address classes, d09 rule names), no dev values.
"""
from __future__ import annotations

import ipaddress
import re

from gateway.components.d09_infra import _INTERNAL_LABELS, _QUALIFIERS, _SVC_TOKENS
from gateway.registry import register

DEFAULT_LAB_TLDS = ("local",)
DEFAULT_DROP_REASONS = ("qualified-label", "propagated")
DEFAULT_LAB_NETS = ()
DEFAULT_EDGE_OCTETS = (0, 1, 254, 255)
_LOOPBACK = ipaddress.ip_network("127.0.0.0/8")
_INTERNAL_AFFIX = re.compile(r"(?:^(?:internal|intern|intra|corp)-|-(?:internal|intern|intra|priv|private|int|corp)$)")


def _address(value: str):
    try:
        return ipaddress.ip_address(value.split("/", 1)[0].strip())
    except ValueError:
        return None


def vouched_host(host: str) -> bool:
    """Does the name itself say "company server": an internal label in the middle or a service-shaped first label?"""
    labels = host.lower().strip(".").split(".")
    if len(labels) < 3:
        return False
    if any(x in _INTERNAL_LABELS or _INTERNAL_AFFIX.search(x) for x in labels[1:-1]):
        return True
    first = labels[0]
    toks = [t for t in re.split(r"[-_\d]+", first) if t]
    qual = any(t in _QUALIFIERS for t in toks) or bool(re.search(r"[a-z]-\d{1,3}$", first))
    return any(t in _SVC_TOKENS and (len(t) > 2 or qual) for t in toks)


def lab_reason(kind: str, value: str, reason: str, drop_reasons=DEFAULT_DROP_REASONS, lab_nets=(),
               edge_octets=DEFAULT_EDGE_OCTETS, loopback: bool = True, lab_tlds=DEFAULT_LAB_TLDS) -> str:
    """Why this d09 candidate is a lab default ('' = it is not)."""
    if kind == "internal_ip":
        addr = _address(value)
        if addr is None:
            return ""
        if loopback and addr in _LOOPBACK:
            return "loopback"
        if reason == "private":
            if any(addr in n for n in lab_nets):
                return "lab-net"
            if "/" not in value and int(addr) & 0xFF in edge_octets:
                return "edge-address"
    elif reason == "internal-tld":
        host = value.lower().strip(".")
        if host.rsplit(".", 1)[-1] in lab_tlds and not vouched_host(host):
            return "lab-tld"
    if reason in drop_reasons:
        return reason
    return ""


@register("r3_lab_infra")
def r3_lab_infra(ctx, cands, params):
    drop_reasons = set(params.get("drop_reasons", DEFAULT_DROP_REASONS))
    lab_tlds = {str(t).lower().lstrip(".") for t in params.get("lab_tlds", DEFAULT_LAB_TLDS)}
    lab_nets = [ipaddress.ip_network(n) for n in params.get("lab_nets", DEFAULT_LAB_NETS)]
    edge_octets = {int(x) for x in params.get("edge_octets", DEFAULT_EDGE_OCTETS)}
    loopback = bool(params.get("loopback", True))
    for c in cands:
        if c.kind not in ("internal_host", "internal_ip") or c.decision == "keep":
            continue
        reason = c.features.get("d09_reason")
        if not reason:
            continue
        why = lab_reason(c.kind, c.value, str(reason), drop_reasons, lab_nets, edge_octets, loopback, lab_tlds)
        if why:
            c.decision = "keep"
            c.features["r3_scope"] = why
    return cands
