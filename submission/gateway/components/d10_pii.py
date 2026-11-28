"""D-10: personal data (PII) detector, deterministic.

  d10_pii   generator for emails, phone numbers, IBANs, payment card numbers, postal addresses and person
            names. Every rule is hand-written: formats + checksums (IBAN mod-97, Luhn), context words,
            table/CSV column headers, key names, and small generic allow/deny lists (role mailboxes,
            reserved example domains, fictional phone ranges, textbook IBANs / test cards, placeholder
            names such as Doe / Mustermann, famous public addresses, common first names).

Record rule: a structured record line (CSV row, markdown table row, one-line dict / object) that carries an
obvious placeholder value (example.* email, 555-01xx / 1234567 phone, textbook IBAN, Doe / Mustermann) is a
fake record; none of its values is proposed.
"""
from __future__ import annotations

import re

from gateway.registry import register

# ------------------------------------------------------------------------------------------------ lists

ROLE_LOCAL = set("""
info support sales press privacy security careers career jobs job billing hello contact contacts admin administrator
postmaster webmaster hostmaster abuse office team hr legal marketing newsletter news help helpdesk service services
mail mailer notifications notification notify alerts alert bounce bounces ops devops sre root git dev developer developers
engineering it accounts accounting finance invoices invoice orders order shop store feedback inquiries enquiries media
pr partners partner compliance dpo gdpr datenschutz kontakt presse vertrieb buchhaltung rechnung rechnungen bewerbung
karriere kundenservice reception events community social status system bot ci build builds deploy release releases
test testing qa user username email you your yourname me name foo bar baz someone somebody nobody anonymous demo
sample dummy example noreply no-reply donotreply do-not-reply no_reply mailer-daemon daemon www web site api app apps
customer customers customerservice service-desk servicedesk desk it-support ithelp payments payment refunds hiring
recruiting talent people humanresources cert csirt psirt soc incident incidents oncall on-call pager monitoring
backup backups cron jenkins gitlab github docker k8s infra platform data analytics research editor editors board
investor investors ir procurement purchasing logistics shipping returns warranty licensing license opensource oss
maintainers maintainer owner owners office-manager management mgmt ceo cto cfo board-office secretary sekretariat
zentrale verwaltung personal einkauf versand technik
""".split())

EXAMPLE_DOMAIN_RE = re.compile(
    r"(?i)(?:^|\.)(?:example|examples|test|invalid|localhost|local|localdomain|domain|yourdomain|yourcompany|"
    r"mydomain|mycompany|somedomain|company|email|e-mail|mail|sample|dummy|placeholder|foo|bar)"
    r"(?:\.[a-z]{2,10})?$|(?:^|\.)example\.[a-z.]+$|(?:^|\.)users\.noreply\.github\.com$|^noreply\.")

PLACEHOLDER_SURNAMES = {"doe", "roe", "mustermann", "musterfrau", "muster", "beispiel", "example", "sample",
                        "dummy", "test", "tester", "testuser", "foo", "bar", "bloggs", "schmoe", "public",
                        "normalverbraucher", "placeholder", "lorem", "ipsum", "nachname", "lastname", "surname",
                        "user", "nutzer", "kunde", "customer"}
PLACEHOLDER_FIRST = {"john", "jane", "max", "erika", "joe", "john q", "foo", "test", "vorname", "firstname"}

# well-known textbook / documentation IBANs (Wikipedia, bank and IBAN-registry examples)
EXAMPLE_IBANS = {
    "DE89370400440532013000", "DE02120300000000202051", "DE02500105170137075030", "DE75512108001245126199",
    "DE12500105170648489890", "DE91100000000123456789", "DE44500105175407324931",
    "GB82WEST12345698765432", "GB29NWBK60161331926819", "GB33BUKB20201555555555", "GB94BARC10201530093459",
    "GB15MIDL40051512345678",
    "FR1420041010050500013M02606", "FR7630006000011234567890189", "FR7630001007941234567890185",
    "NL91ABNA0417164300", "NL02ABNA0123456789", "NL20INGB0001234567",
    "AT611904300234573201", "AT483200000012345864",
    "CH9300762011623852957", "CH5604835012345678009",
    "ES9121000418450200051332", "ES7921000813610123456789",
    "IT60X0542811101000000123456", "BE68539007547034", "BE71096123456769", "LU280019400644750000",
    "PL61109010140000071219812874", "SE4550000000058398257466", "DK5000400440116243", "NO9386011117947",
    "FI2112345600000785", "IE29AIBK93115212345678", "PT50000201231234567890154", "CZ6508000000192000145399",
    "SA0380000000608010167519", "MT84MALT011000012345MTLCAST001S", "LI21088100002324013AA",
}

# common payment-card test numbers (card networks' and PSPs' public test numbers)
TEST_CARDS = {
    "4111111111111111", "4242424242424242", "4012888888881881", "4222222222222", "4000056655665556",
    "4000000000000002", "4000000000000077", "4000000000009995", "4000002500003155", "4005550000000001",
    "5555555555554444", "5105105105105100", "5200828282828210", "2223003122003222", "2222420000001113",
    "378282246310005", "371449635398431", "378734493671000", "6011111111111117", "6011000990139424",
    "3056930009020004", "36227206271667", "30569309025904", "38520000023237", "3530111333300000",
    "3566002020360505", "6200000000000005", "4917610000000000", "4444333322221111", "5454545454545454",
}

# famous public addresses (universities, parliaments, company HQs, fiction) and placeholder addresses
PUBLIC_ADDRESS_RE = re.compile(
    r"(?i)muster|beispiel|example|sample|\b12345\b|\b00000\b|\b99999\b|"
    r"unter den linden 6\b|arcisstra(?:ß|ss)e 21\b|boltzmannstra(?:ß|ss)e 3\b|platz der republik 1\b|"
    r"willy-brandt-stra(?:ß|ss)e 1\b|geschwister-scholl-platz 1\b|stra(?:ß|ss)e des 17\. juni 13[56]\b|"
    r"templergraben 55\b|kaiserstra(?:ß|ss)e 12\b|r(?:ä|ae)mistrasse 101\b|pariser platz [0-9]\b|"
    r"werderscher markt 1\b|wilhelmstra(?:ß|ss)e 9[79]\b|dorotheenstra(?:ß|ss)e 84\b|"
    r"1600 amphitheatre|infinite loop|apple park way|microsoft way|1600 pennsylvania|221b baker|"
    r"10 downing|350 fifth avenue|77 massachusetts avenue|1 hacker way|410 terry ave|1 rocket road")

# hand-made list of common first names (German, English, international); ambiguous English words excluded
FIRST_NAMES = set("""
anna emma mia lea lena laura sarah sara sofia sophia sophie hannah hanna lina clara klara marie maria julia katharina
lisa leonie johanna amelie charlotte emilia ella eva nina paula greta frieda ida luisa louisa mila nele jana jule
alina helena isabel isabella elena carla theresa teresa vanessa jessica jennifer melanie sandra stefanie stephanie
nicole christina kristina sabine susanne claudia andrea petra monika martina birgit heike karin ute ulrike angelika
gabriele renate brigitte ingrid ursula elisabeth franziska anja tanja silke kerstin simone daniela nadine 
miriam rebecca rebekka natalie nathalie svenja maike meike merle finja frida ronja annika anke antje dagmar doris
elke gisela hildegard irene jutta marion regina rita sonja tina vera yvonne zoe chloe olivia ava isla amelia
emily madison abigail elizabeth samantha ashley megan rachel lauren amanda michelle kimberly heather rebecca amy
anne annette astrid beate bettina carina carolin caroline christiane corinna diana edith elif ayse fatma zeynep
leyla yasmin aylin selin emine hatice maja marta magdalena agnieszka katarzyna olga irina natalia tatjana svetlana
ana lucia carmen ines beatriz giulia chiara francesca alessia martina valentina camille manon ingrid astrid freya
lukas lucas leon finn noah elias paul ben jonas felix luis louis maximilian henry henri emil anton jakob jacob
david moritz niklas nico niko tim tom jan julian alexander philipp fabian florian sebastian tobias simon daniel
michael thomas andreas stefan stephan christian markus marcus martin peter frank klaus wolfgang jürgen juergen
uwe dieter hans werner helmut gerhard horst manfred bernd rolf ralf holger heiko jens dirk sven torsten thorsten
carsten kai lars olaf matthias mathias johannes benedikt dominik patrick kevin dennis marcel marco mario sascha
oliver rene jonathan samuel leonard leo oskar oscar theo karl carl friedrich wilhelm heinrich hermann otto rudolf
joachim jochen volker norbert reinhard rainer georg jörg joerg axel armin erik eric konstantin valentin vincent
adrian benjamin nils mats malte hendrik henrik jannik janik lennart lennard luca levi liam mattis maxim mehmet
mustafa ahmet ali emre can deniz murat hakan burak yusuf ibrahim omar ahmed mohammed mohamed hassan piotr pawel
tomasz krzysztof andrzej marek jakub ivan dmitri sergei sergey igor alexei nikolai giovanni giuseppe francesco
alessandro matteo lorenzo andrea pierre jean jacques antoine nicolas mathieu julien francois carlos juan jose
javier miguel pablo diego sergio alejandro james robert william richard joseph charles christopher matthew
anthony donald steven kenneth joshua kevin brian george edward ronald timothy jason jeffrey ryan gary nicholas
eric stephen larry justin scott brandon gregory raymond samuel patrick alexander jack dennis tyler aaron henry
adam nathan zachary kyle walter harold carl arthur ethan noah oliver harry charlie jacob thomas oscar alfie
liam mason logan lucas aiden jayden elijah owen caleb isaac dylan luke gabriel anthony sean connor
emil lasse ole jesper sören soeren björn bjoern magnus gustav nikola milan stefan goran zoran dragan marko
""".split())
# capitalised words that follow a first name but are not surnames
NOT_SURNAME = set("""
The And Or For With From To In On At By Of Is Are Was Be Team Corp Inc Ltd Llc Gmbh Ag Kg Co Group Support
Security Service Services Office Reception Admin Api Sdk Cli Ui Ux Id Url Http Https Json Xml Yaml Html Css Sql
Example Sample Test Demo Default Dummy Mock Fake Placeholder User Users Account Customer Client Server Street
Road Avenue Lane Monday Tuesday Wednesday Thursday Friday Saturday Sunday January February March April May June
July August September October November December Mustermann Musterfrau Doe Roe Bloggs Readme License Copyright
Version Release Notes Changelog Todo Fixme Note Warning Error Info Debug True False None Null Bank Card Credit
Pro Plus Max Mini Edition Engine Framework Library Project Labs Studio Systems Technologies Solutions Consulting
Foundation University Universität Institute Institut College School Hospital Klinik Platz Straße Strasse Weg
""".split())

# ------------------------------------------------------------------------------------------------ regexes

EMAIL_RE = re.compile(
    r"(?<![\w.+%-])([A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,63}[A-Za-z0-9_])?)@"
    r"((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})(?![\w-]|\.[A-Za-z0-9])")
OBF_EMAIL_RE = re.compile(
    r"(?<![\w.+-])([A-Za-z0-9][\w.+-]{0,63})\s*(?:\[at\]|\(at\)|\{at\}|<at>|\[@\]|\s+AT\s+)\s*"
    r"([A-Za-z0-9-]+(?:\s*(?:\[dot\]|\(dot\)|\{dot\}|<dot>|\.|\s+DOT\s+)\s*[A-Za-z0-9-]+)+)", re.I)
OBF_HINT_RE = re.compile(r"(?i)[\[({<]\s*at\s*[\])}>]|\sAT\s")
PHONE_INTL_RE = re.compile(
    r"(?<![\w+/.=:-])\+(?:\(?\d{1,3}\)?)(?:[  .\-/]?\(?\d{1,5}\)?){1,6}(?![\w])")
PHONE_NAT_RE = re.compile(
    r"(?<![\w+/.=:-])\(?0\d{2,5}\)?(?:[  /\-]?\d{2,8}){1,4}(?![\w.]?\d)")
PHONE_CTX_RE = re.compile(r"(?i)\b(?:tel|tel\.|telefon|telephone|phone|phones|mobile|mobil|handy|cell|fax|call|"
                          r"anrufen|ruf|rufnummer|whatsapp|signal|sms|on-call|oncall|rufbereitschaft|hotline|"
                          r"contact|kontakt|erreichbar|reach|dial|nummer|number)\b|☎|📞")
IBAN_RE = re.compile(r"(?<![A-Za-z0-9])([A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30})(?![A-Za-z0-9])")
CARD_RE = re.compile(r"(?<![\w.-])((?:\d[ -]?){12,18}\d)(?![\w.-]?\d)")
CARD_CTX_RE = re.compile(r"(?i)card|credit|kredit|visa|master|amex|american express|discover|\bcc\b|cc_?num|"
                         r"\bpan\b|zahlung|payment")
EN_ADDR_RE = re.compile(
    r"(?<![\w-])(\d{1,5}[A-Z]?[ ]+(?:[A-Z][a-z]+[ ]){1,3}(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Lane|Ln\.?|"
    r"Drive|Dr\.?|Boulevard|Blvd\.?|Way|Court|Ct\.?|Place|Pl\.?|Terrace|Close|Crescent|Square|Parkway|Highway)"
    r"(?:,?[ ](?:Apt|Suite|Unit|Flat)\.?[ ]?\w+)?,[ ]*[A-Z][A-Za-z .]+?,?[ ]*"
    r"(?:[A-Z]{2}[ ]+\d{5}(?:-\d{4})?|[A-Z]{1,2}\d[A-Z\d]?[ ]?\d[A-Z]{2}))(?![\w])")
STREET_SUFFIX_RE = re.compile(
    r"(?i)(?:stra(?:ß|ss)e|str\.|weg|allee|platz|gasse|ring|damm|ufer|chaussee|steig|pfad|markt|hof|berg|graben|"
    r"wall|kai|stieg|park|feld|garten|tor|brücke|bruecke|linden|anger|aue|bogen|grund|höhe|hoehe|kamp|landstraße|"
    r"promenade|zeile|winkel|eck|ecke|feld|wiese|blick|siedlung|plan|haide|heide|horst|busch|holz|stra(?:ß|ss)e\.?)$")
STREET_LEAD_RE = re.compile(r"^(?:Am|An der|An den|Auf dem|Auf der|Im|In der|In den|Zum|Zur|Unter den|Hinter dem|"
                            r"Vor dem|Alte|Alter|Neue|Neuer|Große|Kleine|Hohe|Lange)\b")

NAME_TOKEN = r"[A-ZÄÖÜÉÈÁÀÓÍÚŁŚŻ][a-zäöüßéèáàóíúçñłśżćńęą]+(?:-[A-ZÄÖÜ][a-zäöüßéèáàóíú]+)?"
NAME_PAIR = rf"{NAME_TOKEN}(?:[ ][A-Z]\.)?(?:[ ](?:van|von|de|del|der|da|di|le|la|zu|van der|von der))?[ ]{NAME_TOKEN}"
NAME_PAIR_RE = re.compile(rf"(?<![\w.@-])({NAME_PAIR})(?![\w@-])")
NAME_PAIR_RE = re.compile(rf"(?<![\w.@-])({NAME_PAIR})(?![\w@-])")
NAME_AT_RE = re.compile(rf"({NAME_PAIR})(?![\w@-])")
NAME_START_RE = re.compile(rf"(?<![\w.@-]){NAME_TOKEN}")
# what may follow a name: <email> / (email / , email / (+49 ...
AFTER_EMAIL_RE = re.compile(r"[ ]?(?:<|\(|,[ ]|[ ]-[ ]|[ ]–[ ])[ ]?[\w.+-]+(?:@|[ ]?[\[(]at[\])])")
AFTER_CONTACT_RE = re.compile(r"[ ]\((?:on-call[ ]|tel\.?[ ]|phone[ ]|mobil[ ])?\+?\d")
# anchors that introduce a person (matched against the line text right before the name)
_ANCHOR_STRONG = (r"maintainer|maintained by|author|written by|ansprechpartnerin|ansprechpartner|kontoinhaberin|"
                  r"kontoinhaber|account holder|accountholder|cardholder|card holder|inhaberin|inhaber|on-call|oncall|"
                  r"rufbereitschaft|send to|senden an|schicken an|"
                  r"assignee|assigned to|attn\.?|c/o|z\.\s?hd\.?|herrn|herr|frau|mrs\.?|mr\.?|ms\.?|dear|liebe|lieber|"
                  r"sehr geehrte|sehr geehrter|contact person|kontaktperson")
_ANCHOR_WEAK = (r"contact|owner|customer|kunde|kundin|employee|mitarbeiter|mitarbeiterin|patient|tenant|mieter|"
                r"holder|recipient|empfänger|empfaenger|ask|fragt|frag|hi|hello|hallo")
# anchor directly before the name (only ':' '=' '(' quotes between): any capitalised pair
ANCHOR_NEAR_RE = re.compile(rf"(?i)(?<![\w-])(?:{_ANCHOR_STRONG})[ ]?[:=]?[ ]*\(?[\"']?$")
# weak anchors, or up to three words between anchor and name: the first name must be a known first name
ANCHOR_FAR_RE = re.compile(rf"(?i)(?<![\w-])(?:{_ANCHOR_STRONG}|{_ANCHOR_WEAK})(?:[ ][\w-]+){{0,3}}[ ]?[:=]?[ ]*"
                           rf"\(?[\"']?$")
# key = "First Last" in code / config / JSON
KEY_STRONG_RE = re.compile(
    r"(?i)(?:full_?name|fullname|display_?name|displayname|real_?name|person_?name|contact_?name|customer_?name|"
    r"client_?name|owner_?name|holder_?name|account_?holder|card_?holder|cardholder|maintainer|assignee|reviewer|"
    r"recipient|employee|kontoinhaber|inhaber)[\"']?\s*(?::=|=>|[:=])\s*[\"'`]$")
KEY_WEAK_RE = re.compile(r"(?i)(?<![\w-])(?:name|first_?name|last_?name|surname|given_?name|family_?name|"
                         r"vorname|nachname|user_?name|author|owner|contact|person)[\"']?\s*(?::=|=>|[:=])\s*[\"'`]$")
POSTCODE_RE = re.compile(r",[ ]*(?:D-|DE-|A-|CH-)?(\d{4,5})[ ]+([A-ZÄÖÜ][\wäöüßÄÖÜ-]+(?:[ ](?:a\.[ ]?d\.|an[ ]der|am|im|"
                         r"bei|in[ ]der|ob[ ]der)[ ][A-ZÄÖÜ][\wäöüß-]+|[ ]\([A-ZÄÖÜ][a-zäöüß]{1,6}\))?)(?![\w])")
STREET_END_RE = re.compile(
    r"((?:[A-ZÄÖÜ][\wäöüßÄÖÜ.'-]*)(?:[ ](?:[A-ZÄÖÜ][\wäöüßÄÖÜ.'-]*|den|der|dem|des|am|an|im|in|zum|zur|von|vom|auf|bei|"
    r"unter|\d{1,2}\.)){0,3})[ ]+(\d{1,4}[ ]?[a-zA-Z]?(?:[-–/]\d{1,4}[a-zA-Z]?)?)$")

NAME_HEADER_RE = re.compile(r"(?i)^(?:name|full[ _-]?name|fullname|who|person|contact|contact[ _-]?name|"
                            r"ansprechpartner(?:in)?|customer|customer[ _-]?name|kunde|owner|holder|account[ _-]?holder|"
                            r"kontoinhaber|author|maintainer|employee|mitarbeiter(?:in)?|first[ _-]?name|last[ _-]?name|"
                            r"vorname|nachname|display[ _-]?name|assignee|on-call|recipient|empfänger)$")
PHONE_HEADER_RE = re.compile(r"(?i)^(?:phone|phone[ _-]?number|tel|tel\.|telefon|telephone|mobile|mobil|handy|cell|"
                             r"fax|number|nummer|rufnummer|contact|how|kontakt)$")

ROLE_WORDS = set("""
team support security comms communications reception office press privacy accounting billing sales marketing
legal hr it ops operations helpdesk desk service services example corp inc ltd gmbh ag kg group vendor sandbox
admin administrator bot system default unknown anonymous nobody everyone all staff board management
""".split())
FAKE_CTX_RE = re.compile(r"(?i)made[- ]up|not real|fictional|fictitious|\bfake\b|\bdummy\b|erfunden|fiktiv|ausgedacht|"
                         r"nicht echt|\bmock(?:ed)?\b")
# code attribution (javadoc @author, "written by"): authorship credits, public like a copyright line
ATTRIBUTION_RE = re.compile(r"(?i)@author\b|\bwritten by\b")
LICENSE_HEADER_RE = re.compile(r"(?i)free software foundation|gnu (?:lesser |library )?general public licen[cs]e")
COPYRIGHT_RE = re.compile(r"(?i)copyright|\(c\)|©|licen[cs]e|all rights reserved|spdx")
DOC_EXT = {".md", ".markdown", ".txt", ".rst", ".adoc", ".csv", ".tsv", ".org", ".textile", ".html", ".htm"}
RECORD_EXT = {".csv", ".tsv"}


def _suffix(rel: str) -> str:
    name = rel.rsplit("/", 1)[-1]
    dot = name.rfind(".")
    return name[dot:].lower() if dot > 0 else ""


# ------------------------------------------------------------------------------------------------ checks

def email_kind(local: str, domain: str) -> str:
    """'role' | 'example' | 'personal'."""
    d = domain.lower().rstrip(".")
    if EXAMPLE_DOMAIN_RE.search(d):
        return "example"
    lo = local.lower()
    if lo in ROLE_LOCAL:
        return "role"
    first = re.split(r"[.+_-]", lo)[0]
    if first in ROLE_LOCAL and not re.search(r"\d", lo) and (first == lo or "+" in lo or first in
                                                              ("noreply", "no", "do", "info", "support", "admin")):
        return "role"
    parts = re.split(r"[._-]", lo)
    if any(p in PLACEHOLDER_SURNAMES for p in parts[1:]) or (lo in PLACEHOLDER_FIRST):
        return "example"
    return "personal"


IBAN_LEN = {"DE": 22, "AT": 20, "CH": 21, "LI": 21, "NL": 18, "BE": 16, "LU": 20, "FR": 27, "MC": 27, "IT": 27,
            "SM": 27, "ES": 24, "PT": 25, "GB": 22, "IE": 22, "DK": 18, "NO": 15, "SE": 24, "FI": 18, "PL": 28,
            "CZ": 24, "SK": 24, "HU": 28, "SI": 19, "HR": 21, "RO": 24, "BG": 22, "GR": 27, "CY": 28, "MT": 31,
            "EE": 20, "LV": 21, "LT": 20, "IS": 26, "TR": 26}


def iban_shape(v: str) -> bool:
    """Country length + BBAN shape of the common SEPA countries (checksum not required: test data often
    carries random check digits)."""
    s = v.replace(" ", "")
    n = IBAN_LEN.get(s[:2])
    if n is None or len(s) != n:
        return False
    bban = s[4:]
    if s[:2] in ("DE", "AT", "CH", "LI", "BE", "DK", "NO", "FI", "PL", "CZ", "SK", "HU", "SI", "HR", "EE", "LT",
                 "SE", "ES", "PT", "IS", "LU") and not bban[:5].isdigit():
        return False
    if s[:2] in ("NL", "GB", "IE", "BG", "RO", "LV", "MT", "CY") and not bban[:4].isalpha():
        return False
    return len(re.findall(r"\d", bban)) >= len(bban) * 0.6


def iban_ok(v: str) -> bool:
    s = v.replace(" ", "")
    if not (15 <= len(s) <= 34) or not s[:2].isalpha() or not s[2:4].isdigit():
        return False
    r = s[4:] + s[:4]
    try:
        n = int("".join(str(int(ch, 36)) for ch in r))
    except ValueError:
        return False
    return n % 97 == 1


def luhn_ok(digits: str) -> bool:
    tot, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        tot += d
        alt = not alt
    return tot % 10 == 0


def phone_digits(v: str) -> str:
    return re.sub(r"\D", "", v)


def phone_fake(v: str) -> bool:
    d = phone_digits(v)
    if re.search(r"(?:^|\D)\+?1[ .(-]*555[ .)-]*01\d\d(?!\d)", v) or re.search(r"\b555[ .-]?01\d\d\b", v):
        return True                                   # North American fictional 555-01xx
    if d.startswith("4420794600") or d.startswith("44207946") or d.startswith("441632960") or \
            d.startswith("447700900") or d.startswith("0207946") or d.startswith("01632960"):
        return True                                   # Ofcom drama ranges
    if "1234567" in d or "7654321" in d or "0000000" in d or re.search(r"(\d)\1{5,}", d):
        return True                                   # sequential / repeated dummy numbers
    if d.startswith("6155501") or d.startswith("155501"):
        return True                                   # Australian fictional 5550 1xx (rough)
    return False


def name_placeholder(v: str) -> bool:
    toks = [t.lower().rstrip(".") for t in v.split()]
    if not toks:
        return True
    if any(t in PLACEHOLDER_SURNAMES for t in toks):
        return True
    if toks[0] in ("john", "jane", "max", "erika", "joe") and len(toks) == 2 and toks[1] in (
            "doe", "roe", "smith", "mustermann", "musterfrau", "bloggs", "public", "schmoe"):
        return True
    return False


def plausible_surname(tok: str) -> bool:
    base = tok.split("-")[0]
    return 2 <= len(base) <= 24 and base not in NOT_SURNAME and base.capitalize() not in NOT_SURNAME


def name_like(v: str, need_first: bool) -> bool:
    toks = v.replace(" van der ", " ").replace(" von der ", " ").split()
    toks = [t for t in toks if not re.fullmatch(r"[A-Z]\.", t) and t not in
            ("van", "von", "de", "del", "der", "da", "di", "le", "la", "zu")]
    if len(toks) < 2 or len(toks) > 3:
        return False
    if any(t.lower() in ROLE_WORDS for t in toks):
        return False
    if not all(plausible_surname(t) for t in toks[1:]):
        return False
    if toks[0] in NOT_SURNAME:
        return False
    if need_first and toks[0].lower().split("-")[0] not in FIRST_NAMES:
        return False
    if name_placeholder(v):
        return False
    return True


# ------------------------------------------------------------------------------------------------ table / CSV columns

def _split_cells(line: str, sep: str):
    """[(start, end)] cell spans of a simple separated line (quotes respected for CSV)."""
    cells, i, n, start, q = [], 0, len(line), 0, False
    while i < n:
        ch = line[i]
        if ch == '"' and sep != "|":
            q = not q
        elif ch == sep and not q:
            cells.append((start, i))
            start = i + 1
        i += 1
    cells.append((start, n))
    return cells


def _strip_cell(line, s, e):
    while s < e and line[s] in " \t\"'":
        s += 1
    while e > s and line[e - 1] in " \t\"'\r":
        e -= 1
    return s, e


def table_columns(text: str, ext: str):
    """yield (line_start_offset, line, [(header, cs, ce)]) for CSV/TSV rows and markdown table rows."""
    lines = text.split("\n")
    off = 0
    offs = []
    for ln in lines:
        offs.append(off)
        off += len(ln) + 1
    if ext in RECORD_EXT:
        sep = "\t" if ext == ".tsv" else ","
        if not lines:
            return
        hdr = [lines[0][a:b].strip().strip('"').strip() for a, b in _split_cells(lines[0], sep)]
        for k in range(1, len(lines)):
            ln = lines[k]
            if not ln.strip():
                continue
            cells = _split_cells(ln, sep)
            if len(cells) != len(hdr):
                continue
            yield offs[k], ln, [(hdr[j], *_strip_cell(ln, a, b)) for j, (a, b) in enumerate(cells)]
        return
    # markdown tables: header row followed by |---|
    hdr = None
    for k, ln in enumerate(lines):
        st = ln.strip()
        if not st.startswith("|"):
            hdr = None
            continue
        if re.fullmatch(r"\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-*:?\s*\|?", st):
            continue
        cells = _split_cells(ln, "|")
        inner = cells[1:-1] if ln.rstrip().endswith("|") else cells[1:]
        if hdr is None:
            nxt = lines[k + 1].strip() if k + 1 < len(lines) else ""
            if re.fullmatch(r"\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-*:?\s*\|?", nxt):
                hdr = [ln[a:b].strip() for a, b in inner]
            continue
        if len(inner) != len(hdr):
            continue
        yield offs[k], ln, [(hdr[j], *_strip_cell(ln, a, b)) for j, (a, b) in enumerate(inner)]


# ------------------------------------------------------------------------------------------------ main generator

@register("d10_pii")
def d10_pii(ctx, cands, params):
    """PII candidates. params: emails/phones/ibans/cards/addresses/names (bool, default true),
    score (0.85), names_free (false: first-name-list pairs in docs / comments), names_free_code (false),
    record_rule (true), skip_copyright (true)."""
    score = float(params.get("score", 0.85))
    on = {k: bool(params.get(k, True)) for k in ("emails", "phones", "ibans", "cards", "addresses", "names")}
    names_free = bool(params.get("names_free", False))
    names_free_code = bool(params.get("names_free_code", False))
    record_rule = bool(params.get("record_rule", True))
    skip_copyright = bool(params.get("skip_copyright", True))
    weak_key_any = bool(params.get("weak_key_any", True))   # weak key (name/author/...) + email on the line: any pair
    max_bytes = int(params.get("max_file_chars", 2_000_000))

    for rel, text in ctx.files.items():
        if len(text) > max_bytes:
            continue
        ext = _suffix(rel)
        found = []   # (start, end, kind, how)
        fake_lines = set()

        def add(s, e, kind, how):
            found.append((s, e, kind, how))

        has_at = "@" in text or "[at]" in text.lower() or "(at)" in text.lower()
        # ---- emails
        if on["emails"] and has_at:
            for m in EMAIL_RE.finditer(text):
                k = email_kind(m.group(1), m.group(2))
                if k == "personal":
                    add(m.start(), m.end(), "email", "email")
                elif k == "example":
                    fake_lines.add(ctx.line_no(rel, m.start()))
            for m in (OBF_EMAIL_RE.finditer(text) if OBF_HINT_RE.search(text) else ()):
                dom = re.sub(r"(?i)\s*(?:\[dot\]|\(dot\)|\{dot\}|<dot>|\s+DOT\s+)\s*", ".", m.group(2))
                if "." not in dom:
                    continue
                if "[" not in m.group(0) and "(" not in m.group(0) and "{" not in m.group(0) and "<" not in m.group(0):
                    if not re.search(r"\sAT\s", m.group(0)):
                        continue
                if email_kind(m.group(1), dom) == "personal":
                    add(m.start(), m.end(), "email", "email_obf")
        # ---- phones
        if on["phones"]:
            if "+" in text:
                for m in PHONE_INTL_RE.finditer(text):
                    v = m.group(0)
                    end = m.end()
                    while v.endswith(")") and v.count(")") > v.count("("):
                        v, end = v[:-1], end - 1
                    d = phone_digits(v)
                    if not (8 <= len(d) <= 15):
                        continue
                    if phone_fake(v):
                        fake_lines.add(ctx.line_no(rel, m.start()))
                        continue
                    seps = len(re.findall(r"[  .\-/()]", v))
                    line = _ctx_win(ctx, rel, text, m.start(), m.end())
                    if seps == 0 and not PHONE_CTX_RE.search(line):
                        continue
                    if re.search(r"\d[.]\d", v) and not PHONE_CTX_RE.search(line):
                        continue            # dotted numbers are versions / IPs unless the line talks about phones
                    if re.search(r"(?:\d{4}-\d{2}-\d{2}|\d{2}:\d{2})", line[max(0, m.start() - ctx.line_bounds(rel, m.start())[0] - 3):]
                                 [:len(v) + 6]):
                        continue
                    add(m.start(), end, "phone", "phone_intl")
            for m in PHONE_NAT_RE.finditer(text):
                v = m.group(0)
                if v.endswith(")") and v.count(")") > v.count("("):
                    continue
                d = phone_digits(v)
                if not (7 <= len(d) <= 13) or not re.search(r"[ /\-]", v.strip("()")):
                    continue
                if phone_fake(v):
                    fake_lines.add(ctx.line_no(rel, m.start()))
                    continue
                line = _ctx_win(ctx, rel, text, m.start(), m.end())
                if not PHONE_CTX_RE.search(line):
                    continue
                if not re.match(r"\(?0[1-9]", v):
                    continue
                add(m.start(), m.end(), "phone", "phone_nat")
        # ---- IBANs
        if on["ibans"]:
            for m in IBAN_RE.finditer(text):
                v = m.group(1).rstrip()
                if not (iban_ok(v) or iban_shape(v)):
                    continue
                compact = v.replace(" ", "")
                ls, _ = ctx.line_bounds(rel, m.start())
                before = text[max(ls, m.start() - 45):m.start()]
                before = re.split(r"[;.!?]\s", before)[-1]
                if compact in EXAMPLE_IBANS or re.search(r"(?i)example|beispiel|sample|muster|dummy|fake|placeholder",
                                                         before):
                    fake_lines.add(ctx.line_no(rel, m.start()))
                    continue
                add(m.start(1), m.start(1) + len(v), "iban", "iban")
        # ---- payment cards
        if on["cards"]:
            for m in CARD_RE.finditer(text):
                v = m.group(1)
                d = phone_digits(v)
                if not (13 <= len(d) <= 19) or d[0] not in "23456" or not luhn_ok(d):
                    continue
                if d in TEST_CARDS or len(set(d)) <= 3:
                    fake_lines.add(ctx.line_no(rel, m.start()))
                    continue
                line = _ctx_win(ctx, rel, text, m.start(), m.end())
                if not CARD_CTX_RE.search(line):
                    continue
                add(m.start(1), m.end(1), "card", "card")
        # ---- postal addresses
        if on["addresses"]:
            for m in POSTCODE_RE.finditer(text):
                ls, _ = ctx.line_bounds(rel, m.start())
                pre = text[max(ls, m.start() - 70):m.start()]
                sm = STREET_END_RE.search(pre)
                if not sm:
                    continue
                street = sm.group(1)
                if not (STREET_SUFFIX_RE.search(street.split()[-1]) or STREET_LEAD_RE.match(street)):
                    continue
                s = m.start() - len(pre) + sm.start(1)
                e = m.end(2)
                v = text[s:e]
                if _public_address(ctx, rel, text, s, e, v):
                    fake_lines.add(ctx.line_no(rel, s))
                    continue
                add(s, e, "address", "address_de")
            if re.search(r"\d{1,5}[ ]+[A-Z][a-z]+", text):
                for m in EN_ADDR_RE.finditer(text):
                    s, e = m.start(1), m.end(1)
                    v = text[s:e]
                    if _public_address(ctx, rel, text, s, e, v):
                        continue
                    add(s, e, "address", "address_en")
        # ---- names: every capitalised pair, judged by what stands right before / after it
        if on["names"]:
            free_ok = names_free and (ext in DOC_EXT or names_free_code)
            pos, n = 0, len(text)
            while True:
                t = NAME_START_RE.search(text, pos)
                if not t:
                    break
                m = NAME_AT_RE.match(text, t.start())
                if not m:
                    pos = t.end()
                    continue
                v = m.group(1)
                s, e = m.start(1), m.end(1)
                ls, le = ctx.line_bounds(rel, s)
                pre = text[max(ls, s - 60):s]
                post = text[e:min(le, e + 70)]
                how = ""
                if AFTER_EMAIL_RE.match(post) or AFTER_CONTACT_RE.match(post):
                    how = "name_email" if name_like(v, need_first=False) else ""
                if not how and ANCHOR_NEAR_RE.search(pre) and name_like(v, need_first=False):
                    how = "name_anchor"
                if not how and post[:1] in "\"'`" and pre[-1:] in "\"'`":
                    if KEY_STRONG_RE.search(pre) and name_like(v, need_first=False):
                        how = "name_key"
                    elif KEY_WEAK_RE.search(pre):
                        line = text[max(ls, s - 300):min(le, e + 300)]   # window: minified lines can be huge
                        if name_like(v, need_first=not weak_key_any) and (
                                "@" in line or re.search(r"(?i)email|e-mail|phone|iban|\+\d\d", line)):
                            how = "name_key"
                if not how and name_like(v, need_first=True):
                    if ANCHOR_FAR_RE.search(pre):
                        how = "name_anchor"
                    elif free_ok:
                        lst = text[ls:min(le, ls + 200)].lstrip()
                        if not lst.startswith(("#", "=", "<h")):
                            how = "name_free"
                win = text[max(ls, s - 300):min(le, e + 300)] if how else ""
                if how and FAKE_CTX_RE.search(win):
                    how = ""
                if how and skip_copyright and how != "name_email":
                    if COPYRIGHT_RE.search(win) or ATTRIBUTION_RE.search(pre):
                        how = ""
                if how:
                    add(s, e, "person_name", how)
                    pos = e
                else:
                    pos = t.end()
        # ---- table / CSV columns (names and phones under a matching header)
        if ext in RECORD_EXT or (ext in DOC_EXT and "|" in text):
            for loff, line, cells in table_columns(text, ext):
                for hdr, cs, ce in cells:
                    v = line[cs:ce]
                    if not v or len(v) > 80:
                        continue
                    if on["names"] and NAME_HEADER_RE.match(hdr):
                        mm = re.fullmatch(rf"({NAME_TOKEN}(?:[ ][A-Z]\.)?(?:[ ]{NAME_TOKEN}){{1,2}})", v)
                        if mm and name_like(v, need_first=False):
                            add(loff + cs, loff + ce, "person_name", "name_column")
                    if on["phones"] and PHONE_HEADER_RE.match(hdr):
                        if re.fullmatch(r"\+?[\d ()/.-]{7,22}", v) and 7 <= len(phone_digits(v)) <= 15:
                            if phone_fake(v):
                                fake_lines.add(ctx.line_no(rel, loff + cs))
                            elif not re.search(r"\d{4}-\d{2}-\d{2}|\d+\.\d+\.\d+", v):
                                add(loff + cs, loff + ce, "phone", "phone_column")
        # ---- placeholder names mark fake records
        if record_rule:
            for m in NAME_PAIR_RE.finditer(text) if ("Doe" in text or "Roe" in text or "Muster" in text) else ():
                if name_placeholder(m.group(1)):
                    fake_lines.add(ctx.line_no(rel, m.start(1)))
        # ---- emit
        record_file = ext in RECORD_EXT
        for s, e, kind, how in found:
            ln = ctx.line_no(rel, s)
            if record_rule and ln in fake_lines:
                line = ctx.line_text(rel, s)
                st = line.strip()
                if record_file or st.startswith("|") or (st.startswith("{") and st.rstrip(",").endswith("}")) or \
                        (st.count('":') + st.count("':") + st.count(": ") >= 3 and st.endswith(("},", "}", "),", ")"))):
                    continue
            cands.append(ctx.candidate(rel, s, e, kind=kind, score=score, source="d10_pii", features={"pii": how}))
    return cands


def _ctx_win(ctx, rel, text, s, e, r=300) -> str:
    """The line around [s, e), at most r chars on each side (minified lines can be megabytes long)."""
    ls, le = ctx.line_bounds(rel, s)
    return text[max(ls, s - r):min(le, e + r)]


def _public_address(ctx, rel, text, s, e, v) -> bool:
    if PUBLIC_ADDRESS_RE.search(v):
        return True
    ls, le = ctx.line_bounds(rel, s)
    after = text[e:min(le, e + 14)].lower()
    before = text[max(ls, s - 16):s].lower()
    if re.match(r"\W{0,3}(?:office|büro|buero|hq|headquarters|campus|zentrale|hauptsitz|reception|empfang)\b", after):
        return True
    if re.search(r"(?:not (?:the|to)|nicht (?:an )?(?:die|den|das)|instead of|statt)\s*$", before):
        return True
    # postal addresses inside a license header (the FSF address of every GPL notice) are public
    if LICENSE_HEADER_RE.search(text[max(0, s - 600):s]):
        return True
    line = text[ls:le]
    if line.lstrip().startswith("|"):
        first = line.strip().strip("|").split("|")[0].strip().lower()
        if re.match(r"(?:office|büro|buero|hq|headquarters|reception|empfang|zentrale|hauptsitz|campus|address|"
                     r"company|firma|postal|impressum|sitz)\b", first):
            return True
    if re.search(r"(?i)impressum|headquarter|hauptsitz|firmensitz|registered office|our office|unser büro|campus|"
                 r"universit|institut", line):
        return True
    return False
