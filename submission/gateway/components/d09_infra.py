"""D-09: internal infrastructure (internal hostnames, private / own server IPs). Deterministic, stdlib only.

  d09_infra_policy   reads the repo's own docs (markdown / text / rst) for statements that call a zone, an
                     address block, a host or an IP internal (private zone, split-horizon, VPN, "belongs to us",
                     "not reachable from the internet") or public / external ("public", "website", "not ours",
                     "run by others", NTP, resolvers, webhooks, mirrors). Result goes to ctx.policy["d09"].
  d09_infra          proposes every hostname and IPv4 (also CIDR) in every file and masks the internal ones:
                       1. docs policy (explicit public/external -> never; internal host, host in a private zone,
                          IP in our address block -> mask)
                       2. reserved / documentation / loopback / link-local / well-known resolvers -> never
                       3. cloud private endpoints (RDS, ElastiCache, VPC endpoints, internal ELB, *.internal, ...)
                       4. internal pseudo-TLDs and labels (.internal .lan .local .corp .intra .priv, corp., -internal)
                       5. service-shaped first label (db, vault, crm-prod, auth-replica, etl-api-04 ...) on a
                          non-public domain, unless the first label is public-facing (www, status, api, docs ...)
                       6. RFC1918 / CGNAT addresses with a non-trivial host part
                       7. public IPv4 only with internal context in its own clause (bastion, jump host, db ...)
                     The host / IP value only is masked (URL scheme, port and path stay).

All lists below are generic (formats, keywords, well-known public services); no dev values.
"""
from __future__ import annotations

import ipaddress
import re

from gateway.registry import register

# ----------------------------------------------------------------------------------------------- lexicon

# TLDs we accept for a hostname candidate (file extensions like .py .sh .md .rs .js .pl are left out on purpose)
_TLDS = set("""
com net org io de eu cloud systems dev app ai co uk fr nl at ch us info biz tech online site xyz me tv cc
ru cn jp br in au ca se no dk fi es it cz be lu li pt ie gr hu ro sk si hr bg lt lv ee is tr il za nz sg hk
kr tw mx ar cl gov edu mil services network digital solutions works global group company zone space link
live tools agency consulting team host hosting center
internal local lan corp intra intranet priv private home arpa localdomain consul svc
""".split())
_INTERNAL_TLDS = {"internal", "local", "lan", "corp", "intra", "intranet", "priv", "private", "consul", "svc",
                  "home.arpa"}
_RESERVED_TLDS = {"example", "test", "invalid", "localhost"}
_EXAMPLE_DOMAINS = {"example.com", "example.org", "example.net", "example.de", "example.io", "localhost.localdomain"}

# well-known public registrable domains (SaaS, clouds' public APIs, package registries, OSS foundations)
_KNOWN_PUBLIC = set("""
github.com githubusercontent.com github.io gitlab.com bitbucket.org atlassian.net atlassian.com
google.com googleapis.com gstatic.com googleusercontent.com gmail.com youtube.com goo.gl
microsoft.com microsoftonline.com azure.com windows.net live.com office.com office365.com azureedge.net
amazon.com amazonaws.com cloudfront.net awsstatic.com aws.dev
cloudflare.com cloudflare-dns.com fastly.net akamai.net akamaihd.net jsdelivr.net unpkg.com cdnjs.com
npmjs.org npmjs.com yarnpkg.com pypi.org pythonhosted.org python.org rubygems.org crates.io golang.org go.dev
maven.org apache.org jenkins.io terraform.io hashicorp.com docker.io docker.com quay.io gcr.io k8s.io
kubernetes.io helm.sh debian.org debian.net ubuntu.com canonical.com centos.org fedoraproject.org redhat.com
opensuse.org suse.com gnome.org kde.org freedesktop.org kernel.org gnu.org mozilla.org mozilla.net
wikimedia.org wikipedia.org sourceforge.net readthedocs.io readthedocs.org stackoverflow.com
slack.com slack-edge.com sentry.io stripe.com paypal.com twilio.com sendgrid.net sendgrid.com mailgun.org
auth0.com okta.com onelogin.com datadoghq.com datadoghq.eu newrelic.com pagerduty.com heroku.com
herokuapp.com vercel.app netlify.app netlify.com digitalocean.com linode.com hetzner.com hetzner.de ovh.net
facebook.com twitter.com x.com linkedin.com instagram.com apple.com icloud.com
letsencrypt.org openssl.org w3.org ietf.org json-schema.org schema.org opensource.org creativecommons.org
""".split())

# first labels of public-facing hosts
_PUBLIC_FIRST = set("""
www www2 web status statuspage api apis shop store portal kunden customer customers docs doc documentation
blog news press presse help support careers jobs karriere cdn static assets media img images fonts
login signin accounts account id sso auth0 oauth oauth2 mail smtp imap pop mx newsletter forum community
download downloads files sftp ftp edi mirrors mirror registry repo repo1 hooks webhooks s3 sts ec2 storage
management maps analytics tracking pay checkout m mobile en de ir investors about info partner partners
developer developers dev-portal public status-page app home landing
""".split())

# tokens of first labels that name an internal service / role
_SVC_TOKENS = set("""
vault db database pg postgres postgresql psql mysql mariadb mssql sql oracle mongo mongodb redis memcache
memcached cache mq rabbit rabbitmq kafka zk zookeeper etcd ldap ldaps ad dc crm erp billing ledger etl
payments payment reports reporting report auth grafana prometheus kibana elastic elasticsearch es logstash
loki jenkins argocd argo gitlab git gitea nexus artifactory harbor sonar sonarqube jira confluence wiki
admin bastion jump jumphost vpn gw nfs smb backup backups k8s kube kubernetes master worker node nodes
replica primary secondary standby internal intranet mgmt infra monitoring metrics logs syslog warehouse
dwh bi hr payroll inventory orders svc srv batch cron scheduler queue search solr minio rds proxy
lb ingress mail-relay relay-int build ci-int nas san storage-int fileserver printer dns-int ntp-int
""".split())
_QUALIFIERS = set("""
prod production replica primary secondary standby staging stage preprod qa uat internal int priv private
intern mgmt master slave ro rw dr
""".split())
_INTERNAL_LABELS = {"corp", "internal", "intra", "intranet", "int", "priv", "private", "intern", "vpn", "mgmt",
                    "dc1", "dc2", "dc3", "rz", "office", "lan", "infra"}

_CLOUD_PRIVATE = re.compile(
    r"(?:\.rds\.amazonaws\.com|\.cache\.amazonaws\.com|\.vpce\.amazonaws\.com|\.es\.amazonaws\.com"
    r"|\.docdb\.amazonaws\.com|\.redshift\.amazonaws\.com|\.compute\.internal|\.ec2\.internal"
    r"|\.internal\.cloudapp\.net|\.database\.windows\.net|\.redis\.cache\.windows\.net"
    r"|\.database\.azure\.com|\.privatelink\.[a-z0-9.-]+|\.svc\.cluster\.local|\.cluster\.local)$"
    r"|^internal-[a-z0-9-]+\.[a-z0-9-]+\.elb\.amazonaws\.com$"
    r"|^vpc-[a-z0-9-]+\.[a-z0-9-]+\.es\.amazonaws\.com$", re.I)

# ----------------------------------------------------------------------------------------------- regexes

_HOST_RE = re.compile(
    r"(?<![\w.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,23}[A-Za-z0-9])"
    r"(?![\w-]|\.[A-Za-z0-9])")
_OCT = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IP_RE = re.compile(rf"(?<![\w.]){_OCT}(?:\.{_OCT}){{3}}(?:/(?:3[0-2]|[12]?\d)(?!\d))?(?![\w]|\.\d)")

# ----------------------------------------------------------------------------------------------- IP classes

_NETS = lambda *xs: [ipaddress.ip_network(x) for x in xs]  # noqa: E731
_PRIVATE = _NETS("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
_NEVER = _NETS("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3", "192.0.2.0/24", "198.51.100.0/24",
               "203.0.113.0/24", "192.0.0.0/24", "198.18.0.0/15",
               # well-known public services: GitHub (meta API), public resolvers / time
               "140.82.112.0/20", "192.30.252.0/22", "185.199.108.0/22", "143.55.64.0/20",
               "1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32", "8.8.4.4/32", "9.9.9.9/32", "149.112.112.112/32",
               "208.67.222.222/32", "208.67.220.220/32", "4.2.2.1/32", "4.2.2.2/32", "94.140.14.14/32",
               "162.159.200.0/24", "216.239.35.0/24")

_INT_CTX = re.compile(
    r"(?i)bastion|jump|ssh|\bdb\b|database|postgres|mysql|redis|upstream|backend|internal|intern\b|private"
    r"|\bprod\b|production|\bvpn\b|office|origin|primary|replica|\bnode\b|master|cluster|ingress|egress|\bnat\b"
    r"|trusted|whitelist|allowlist|syslog|ldap|\bour\b|unser|server|_host|host_|\bhost\b|_ip\b|\bip_|_addr")
_EXT_CTX = re.compile(
    r"(?i)\bntp\b|\btime\b|\bdns\b|resolver|nameserver|public|öffentlich|mirror|webhook|github|google|cloudflare"
    r"|\bcdn\b|partner|vendor|external|extern\b|third|\btheir\b|\bthey\b|example|beispiel|\bdocs?\b|status"
    r"|relay|others|not ours|nicht unser|dienstleister|customer|kunde")

# ----------------------------------------------------------------------------------------------- docs policy

_DOC_EXT = (".md", ".markdown", ".rst", ".txt", ".adoc")
_POL_EXT = re.compile(
    r"(?i)not ours|not our own|run by others|operated by|they operate|which they|third[- ]party|external"
    r"|\bvendor|partner|webhooks?\b|\bntp\b|time server|time from|resolver|mirror|nicht unser|fremd|dienstleister"
    r"|betrieben von|extern\b")
_POL_PUB = re.compile(
    r"(?i)\bpublic\b|publicly|öffentlich|website|webseite|web site|homepage|status page|statusseite"
    r"|meant to be reachable|is reachable|are reachable from the internet|erreichbar sind")
_POL_INT = re.compile(
    r"(?i)(?:internal|private|intern|privat)\w*\s+(?:\w+\s+){0,2}(?:hosts?|zone|network|netz\w*|servers?|names?"
    r"|address\w*|ips?|dns|domain|endpoints?|only|machines?|systems?)\b|intranet|\bvpn\b|split[- ]horizon"
    r"|not reachable|unreachable|none of these are reachable|nicht erreichbar|nicht öffentlich|only inside|nur im"
    r"|belongs? to us|gehör\w* uns|our (?:own )?(?:servers|machines|hosts|network|address|block|range|zone|subnet"
    r"|data ?cent)|unsere? (?:server|maschinen|netz|adress)|address block|adressblock|private zone")
_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z`*\"'(\[])|(?<=:)\s*$")
_CLAUSE_SPLIT = re.compile(r";|\(|\)|\s-\s|\s–\s|:\s")
_BACKTICK = re.compile(r"`([^`\n]{3,80})`")


def _classify(text: str) -> str:
    # order: explicit external / public beat internal, except a negated reachability ("not reachable")
    if re.search(r"(?i)not reachable|none of these are reachable|nicht erreichbar|unreachable|nicht öffentlich",
                 text):
        return "int"
    if _POL_EXT.search(text):
        return "ext"
    if _POL_PUB.search(text):
        return "pub"
    if _POL_INT.search(text):
        return "int"
    return ""


def _values_in(text: str):
    """(value, is_ip) for every hostname / IP / CIDR in text."""
    out = []
    taken = []
    for m in _IP_RE.finditer(text):
        out.append((m.group(0), True))
        taken.append((m.start(), m.end()))
    for m in _HOST_RE.finditer(text):
        if any(s <= m.start(1) < e for s, e in taken):
            continue
        h = m.group(1)
        if h.rsplit(".", 1)[-1].lower() in _TLDS:
            out.append((h.lower(), False))
    return out


def _paragraph_units(text: str):
    """Yield (kind, text) units: 'head' for markdown headers, 'item' for list items / table rows, 'sent' for
    sentences of normal paragraphs (joined across line breaks), 'blank' for paragraph breaks."""
    para = []

    def flush():
        if para:
            joined = " ".join(para)
            for s in _SENT_SPLIT.split(joined):
                if s and s.strip():
                    yield ("sent", s.strip())
            para.clear()

    for raw in text.split("\n"):
        line = raw.strip()
        if not line:
            yield from flush()
            yield ("blank", "")
        elif line.startswith("#"):
            yield from flush()
            yield ("head", line)
        elif re.match(r"^(?:[-*+]|\d+[.)])\s", line) or line.startswith("|"):
            yield from flush()
            yield ("item", line)
        else:
            para.append(line)
    yield from flush()


def build_policy(files: dict) -> dict:
    pol = {"int_hosts": set(), "pub": set(), "zones": set(), "blocks": [], "int_ips": set()}
    for rel, text in files.items():
        low = rel.lower()
        base = low.rsplit("/", 1)[-1]
        if not (low.endswith(_DOC_EXT) or base.startswith(("readme", "network", "infra", "netzwerk"))):
            continue
        if len(text) > 200_000:
            continue
        section = ""
        lead = ""          # class of a sentence ending with ':' (applies to the following list / table)
        for kind, unit in _paragraph_units(text):
            if kind == "head":
                section = _classify(unit)
                lead = ""
                continue
            if kind == "blank" or len(unit) > 1500:
                continue
            if kind == "sent":
                lead = _classify(unit) if unit.rstrip().endswith(":") else ""
            ucls = None
            for clause in _CLAUSE_SPLIT.split(unit):
                vals = _values_in(clause)
                if not vals:
                    continue
                ccls = _classify(clause)
                if not ccls and kind == "sent":
                    if ucls is None:
                        ucls = _classify(unit)
                    ccls = ucls
                explicit = bool(ccls)
                if not ccls:
                    ccls = (lead if kind == "item" else "") or section
                for v, is_ip in vals:
                    if ccls in ("pub", "ext"):
                        if explicit:
                            pol["pub"].add(v)
                        else:
                            pol.setdefault("weak_pub", set()).add(v)
                    elif ccls == "int":
                        if is_ip:
                            if "/" in v:
                                try:
                                    net = ipaddress.ip_network(v, strict=False)
                                    if net.prefixlen >= 16 and not any(net.subnet_of(p) for p in _NEVER
                                                                       if p.version == net.version):
                                        pol["blocks"].append(net)
                                except ValueError:
                                    pass
                            else:
                                pol["int_ips"].add(v)
                        else:
                            labels = v.split(".")
                            zone_word = re.search(r"(?i)zone|split[- ]horizon|\bunder\b|\bunter\b", clause) or (
                                not _classify(clause) and re.search(r"(?i)zone|split[- ]horizon", unit))
                            if zone_word and (len(labels) == 2 or f"`{v}`" in clause.lower()):
                                pol["zones"].add(v)
                            elif len(labels) >= 3:
                                pol["int_hosts"].add(v)
    # a value both explicitly public and internal stays public; zones never include well-known domains
    pol["zones"] = {z for z in pol["zones"] if _registrable(z) not in _KNOWN_PUBLIC and z not in _EXAMPLE_DOMAINS}
    pol["int_hosts"] -= pol["pub"]
    pol["int_ips"] -= pol["pub"]
    return pol


def _registrable(h: str) -> str:
    p = h.split(".")
    if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in ("co", "com", "org", "net", "ac", "gov"):
        return ".".join(p[-3:])
    return ".".join(p[-2:])


@register("d09_infra_policy")
def d09_infra_policy(ctx, cands, params):
    ctx.policy["d09"] = build_policy(ctx.files)
    return cands


# ----------------------------------------------------------------------------------------------- scoring

def host_verdict(h: str, pol: dict, ctx_text: str = "") -> tuple:
    """(mask?, reason) for a lower-case hostname."""
    labels = h.split(".")
    tld = labels[-1]
    first = labels[0]
    reg = _registrable(h)
    if tld in _RESERVED_TLDS or reg in _EXAMPLE_DOMAINS or first == "localhost" or h.endswith(".example.com"):
        return False, "reserved"
    if first in _TLDS and len(labels) >= 3 and first in ("com", "org", "net", "io", "de", "eu", "uk"):
        return False, "package-name"
    if h in pol.get("pub", ()):
        return False, "policy-public"
    if _CLOUD_PRIVATE.search(h):
        return True, "cloud-private"
    if reg in _KNOWN_PUBLIC:
        return False, "known-public"
    if h in pol.get("int_hosts", ()):
        return True, "policy-internal"
    for z in pol.get("zones", ()):
        if h.endswith("." + z):
            return True, "policy-zone"
    if h in pol.get("weak_pub", ()):
        return False, "policy-weak-public"
    if len(labels) < 3:
        return False, "short"
    if tld in _INTERNAL_TLDS or h.endswith(".home.arpa"):
        return True, "internal-tld"
    if first in _PUBLIC_FIRST:
        return False, "public-first"
    mid = labels[1:-1]
    if any(x in _INTERNAL_LABELS for x in mid) or any(
            x.endswith(("-internal", "-intern", "-intra", "-priv", "-private", "-int", "-corp-internal"))
            or x.startswith(("internal-", "intern-", "intra-", "corp-")) for x in mid):
        return True, "internal-label"
    if tld in ("org", "edu", "gov", "mil", "int"):
        return False, "org-tld"
    toks = [t for t in re.split(r"[-_\d]+", first) if t]
    qual = any(t in _QUALIFIERS for t in toks) or bool(re.search(r"[a-z]-\d{1,3}$", first))
    svc = any(t in _SVC_TOKENS and (len(t) > 2 or qual) for t in toks)
    if svc:
        return True, "service-label"
    if qual and toks:
        return True, "qualified-label"
    return False, "unknown"


def ip_verdict(v: str, pol: dict, clause: str) -> tuple:
    try:
        net = ipaddress.ip_network(v, strict=False)
    except ValueError:
        return False, "bad"
    addr = net.network_address if "/" in v else ipaddress.ip_address(v.split("/")[0])
    if v in pol.get("pub", ()):
        return False, "policy-public"
    if v in pol.get("int_ips", ()):
        return True, "policy-internal"
    for b in pol.get("blocks", ()):
        if net.subnet_of(b) if "/" in v else addr in b:
            return True, "policy-block"
    if v in pol.get("weak_pub", ()):
        return False, "policy-weak-public"
    if any(addr in n for n in _NEVER):
        return False, "reserved"
    if "/" in v and net.prefixlen <= 16:
        return False, "wide-range"
    o = [int(x) for x in str(addr).split(".")]
    if o[3] == 255 or o[0] == 255:
        return False, "mask"
    if any(addr in n for n in _PRIVATE):
        # default gateways / bridges / home-router and example ranges: 10.0.0.1, 192.168.1.x, 172.17.0.x
        if o[0] == 192 and o[2] in (0, 1):
            return False, "home-range"
        if o[0] == 172 and o[2] == 0:
            return False, "bridge"
        if o[0] == 10 and o[1] < 10 and o[2] < 10:
            return False, "small"
        if o[1] == o[2] == o[3] or o[2] == o[3] == 0:
            return False, "trivial"
        return True, "private"
    # public address: needs internal context in its own clause and no external hint; never version-like
    if max(o) < 32 or "/" in v or re.search(r"(?i)version|release|\bv\d|\bjdk|\bjre", clause):
        return False, "version-like"
    if _EXT_CTX.search(clause):
        return False, "public-ext"
    if _INT_CTX.search(clause):
        return True, "public-int-ctx"
    return False, "public"


CLAUSE_WINDOW = 1000   # R2-04: chars on each side; whole minified / one-line JSON lines made this quadratic


def _clause(ctx, rel: str, s: int, e: int) -> str:
    ls, le = ctx.line_bounds(rel, s)
    ls, le = max(ls, s - CLAUSE_WINDOW), min(le, e + CLAUSE_WINDOW)
    line = ctx.files[rel][ls:le]
    a, b = s - ls, e - ls
    cuts = [m.end() for m in re.finditer(r";|\(|\)|(?<=[.!?])\s|,\s", line[:a])]
    left = cuts[-1] if cuts else 0
    m = re.search(r";|\(|\)|[.!?]\s|,\s", line[b:])
    right = b + m.start() if m else len(line)
    return line[left:right]


_CODE_EXT = (".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".go", ".java", ".kt", ".kts", ".scala", ".rb",
             ".php", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".swift", ".rs", ".vue", ".groovy", ".dart", ".lua")


def _in_literal(ctx, rel: str, s: int) -> bool:
    """Rough test for code files: is offset s inside a string literal or a comment of its line?"""
    ls, _ = ctx.line_bounds(rel, s)
    pre = ctx.files[rel][ls:s]
    if "//" in pre or "#" in pre or "/*" in pre or pre.lstrip().startswith("*"):
        return True
    for q in ('"', "'", "`"):
        if (pre.count(q) - pre.count("\\" + q)) % 2 == 1:
            return True
    return False


@register("d09_infra")
def d09_infra(ctx, cands, params):
    """params: score (0.9), hosts (true), ips (true), public_ips (true), service_labels (true)."""
    score = float(params.get("score", 0.9))
    do_hosts = params.get("hosts", True)
    do_ips = params.get("ips", True)
    pub_ips = params.get("public_ips", True)
    svc_labels = params.get("service_labels", True)
    skip_reasons = set(params.get("skip_reasons", []))
    pol = ctx.policy.get("d09")
    if pol is None:
        pol = ctx.policy["d09"] = build_policy(ctx.files)
    hcache: dict = {}
    found = []          # (rel, s, e, value, kind, reason)
    ip_mask_vals = set()
    for rel, text in ctx.files.items():
        if len(text) > 2_000_000:
            continue
        ip_spans = []
        is_code = rel.lower().endswith(_CODE_EXT)
        if do_ips and "." in text:
            for m in _IP_RE.finditer(text):
                v = m.group(0)
                ip_spans.append((m.start(), m.end()))
                ok, why = ip_verdict(v, pol, _clause(ctx, rel, m.start(), m.end()))
                if why == "public-int-ctx" and not pub_ips:
                    ok = False
                if ok and why not in skip_reasons:
                    found.append((rel, m.start(), m.end(), v, "internal_ip", why))
                    ip_mask_vals.add(v)
        if do_hosts and "." in text:
            for m in _HOST_RE.finditer(text):
                h = m.group(1)
                tld = h.rsplit(".", 1)[-1].lower()
                if tld not in _TLDS:
                    continue
                s, e = m.start(1), m.end(1)
                if any(a <= s < b for a, b in ip_spans):
                    continue
                if is_code and not _in_literal(ctx, rel, s):
                    continue
                hl = h.lower()
                r = hcache.get(hl)
                if r is None:
                    r = hcache[hl] = host_verdict(hl, pol)
                ok, why = r
                if why in ("service-label", "qualified-label") and not svc_labels:
                    ok = False
                if ok and why not in skip_reasons:
                    found.append((rel, s, e, h, "internal_host", why))
    # an IP masked anywhere is masked everywhere (one value, one placeholder)
    if do_ips and ip_mask_vals:
        have = {(f[0], f[1]) for f in found}
        for rel, text in ctx.files.items():
            if len(text) > 2_000_000:
                continue
            for m in _IP_RE.finditer(text):
                if m.group(0) in ip_mask_vals and (rel, m.start()) not in have:
                    found.append((rel, m.start(), m.end(), m.group(0), "internal_ip", "propagated"))
    for rel, s, e, v, kind, why in found:
        c = ctx.candidate(rel, s, e, kind=kind, score=score, source="d09_infra")
        c.features["d09_reason"] = why
        c.decision = "mask"
        cands.append(c)
    return cands
