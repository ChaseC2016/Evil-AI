"""Interpret offline catalog questions and identifiers without invoking the model."""
import re

DASHES = str.maketrans({c: "-" for c in "‐‑‒–—−"})
FUNCTIONS = {"GV", "ID", "PR", "DE", "RS", "RC"}
NIST_WORDS = re.compile(r"\b(?:nist|csf|cybersecurity framework)\b", re.I)
MITRE_WORDS = re.compile(r"\b(?:mitre|att\s*&\s*ck|attack (?:technique|tactic)s?)\b", re.I)
CVE_WORDS = re.compile(r"\b(?:cves?|nvd|kev|cvss|cisa kev)\b", re.I)
VULN_WORDS = re.compile(r"\b(?:vulnerabilit(?:y|ies)|vuln|backdoor|zero[- ]day)\b", re.I)

# Capture the entire ID-shaped token before validating it. A malformed child
# like T1059.12 must never be looked up as its valid parent, T1059.
ID_TOKEN = re.compile(
    r"\b(?:CVE(?:\s+ID)?[ \t:#-]*\d\w*(?:(?:\s*-\s*(?=\d)|\s+(?=\d)|-(?=\w))\w+)*"
    r"|(?:GV|ID|PR|DE|RS|RC)\s*\.\s*\w+(?:(?:\s*-\s*(?=\d)|\s+(?=\d)|-(?=\w))\w+)*"
    r"|(?:TA|DS|DC|DET|AN|T|M|S|G|C)[ \t]*\d\w*)"
    r"(?:\s*\.\s*(?=\d)\w+|[.\-]\w+|[/.:_-]+\d\w*)*", re.I)
CVE_ID = re.compile(r"CVE-(\d{4})-(\d{4,})", re.ASCII)
MITRE_ID = re.compile(r"(?:T\d{4}(?:\.\d{3})?|(?:TA|M|S|G|C|DC|DS|AN|DET)\d{4})", re.ASCII)
NIST_ID = re.compile(r"(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}(?:-\d{2})?", re.ASCII)
FUNCTION_TOKEN = re.compile(r"\b(?:GV|ID|PR|DE|RS|RC)\b(?!\s*\.\s*\w)", re.I)


def identifiers(text):
    """Return ordered, unique canonical IDs and any malformed ID-shaped inputs."""
    text = text.translate(DASHES)
    found = []
    invalid = []
    spans = []
    for match in ID_TOKEN.finditer(text):
        raw = match.group()
        if re.match(r"[-_](?:$|[\s?!,;])", text[match.end():]):
            invalid.append(raw + text[match.end()])
            continue
        spans.append(match.span())
        value = re.sub(r"\s*([.\-])\s*", r"\1", raw.upper())
        if value.startswith("CVE"):
            value = re.sub(r"^CVE(?:\s+ID)?[\s:#-]*", "CVE-", value)
        value = re.sub(r"^((?:TA|DS|DC|DET|AN|T|M|S|G|C))\s+(?=\d)", r"\1", value)
        value = re.sub(r"\s+", "-", value)
        if any(pattern.fullmatch(value) for pattern in (CVE_ID, MITRE_ID, NIST_ID)):
            found.append((match.start(), value))
        else:
            invalid.append(raw)

    # 'ID' is also an ordinary word ("what is its CVE ID?").
    function_request = bool(re.search(r"\bfunctions?\b", text, re.I))
    function_query = bool(NIST_WORDS.search(text)) or function_request
    for match in FUNCTION_TOKEN.finditer(text):
        if any(a <= match.start() < b for a, b in spans):
            continue
        raw = match.group()
        standalone = text.strip(" \t.!?").upper() == raw.upper()
        if raw.upper() == "ID" and not standalone and not (function_request and raw.isupper()):
            if not re.search(r"(?:\bfunction\s+|\b(?:nist|csf)\s+)$", text[:match.start()], re.I):
                continue
            if text[match.end():].strip(" \t?!.,"):
                continue
        short_lookup = raw.isupper() and re.fullmatch(
            r"(?:explain|what is|lookup|look up|show)\s+" + raw + r"[?!. ]*", text, re.I
        )
        if standalone or short_lookup or (function_query and (raw.isupper() or not spans)):
            found.append((match.start(), raw.upper()))
    return list(dict.fromkeys(v for _, v in sorted(found))), list(dict.fromkeys(invalid))


FILLER = set("""
    a an the is are am was were be been of for from to in into on at and or with
    by as which what when where who whose how why there any anything does did do
    it its this that these those me i we my our about can could would should please
    give find get lookup look up search list show tell explain describe
    includes include included including involves associated related relates relate
    maps mapped map mapping relevant relevance address addresses regarding named
    called known new latest local imported database catalog record records entry
    entries number numbers id ids identifier identifiers using use used uses
    cve cves nvd cisa kev cvss nist csf mitre att ck enterprise framework
    frameworks technique techniques tactic tactics outcome outcomes control controls
    subcategory subcategories category categories function functions version
    information info details detail more any both also found have has had if
    matches match matching you your
""".split())
CVE_FILLER = {"vulnerability", "vulnerabilities", "vuln", "vulnrability",
              "vulnrabilities", "vulnreability", "vulnability", "flaw", "issue", "bug", "affect", "affects", "affecting", "affected",
              "fix", "mitigate", "mitigation", "patch", "corresponds", "associated"}


def words(text):
    return re.findall(r"[^\W_]+", text.casefold())


CVE_PLURAL = re.compile(r"\bcve['’]s\b", re.I)


def product_phrase(question):
    """Treat a quoted name or 'find CVEs for <product>' as a literal product search."""
    text = CVE_PLURAL.sub("CVEs", question.strip())
    quoted = re.findall(r'["“]([^"”]+)["”]', text)
    if len(quoted) == 1:
        return tuple(words(quoted[0]))
    match = re.fullmatch(r"(?:(?:find|list|show|search(?: for)?|look up)\s+(?:me\s+)?(?:all\s+)?)?"
                         r"cves?\s+(?:for|affecting|in)\s+(.+?)[?.!]*", text, re.I)
    if match and not re.search(r"\b(?:and|or)\b", match[1], re.I):
        name = words(match[1])
        if len(name) > 1:
            return tuple(name)
    return ()


def phrase_pattern(phrase):
    if phrase:
        return re.compile(r"(?<![^\W_])" + r"[\W_]+".join(map(re.escape, phrase)) + r"(?![^\W_])", re.I)
    return None


def keywords(question, *, cve=False):
    """Keep product names and numbers. Ignore version labels belonging to CSF."""
    question = CVE_PLURAL.sub("CVEs", question)
    quoted = re.findall(r'["“]([^"”]+)["”]', question)
    literal = set(words(" ".join(quoted)))
    text = re.sub(r"\b(?:CSF|cybersecurity framework)(?:\s*(?:v(?:ersion)?\s*)?2\.0)?\b", " ", question, flags=re.I)
    text = re.sub(r"\b(?:cybersecurity framework|command to look up)\b", " ", text, flags=re.I)
    stop = FILLER | CVE_FILLER if cve else FILLER
    return tuple(dict.fromkeys(w for w in words(text) if w not in stop or w in literal))


IMPACT_TERM = r"(?:impacts?|effects?|risks?|consequences?|implications?)"
IMPACT_QUESTION = re.compile(
    rf"\b(?:{IMPACT_TERM}|what (?:could|can|might|would) (?:happen|go wrong)|"
    r"what (?:could|can|might|would) (?:it|this|that) (?:do to|mean for)|"
    r"why (?:does|would|should) (?:it|this|that) matter|what (?:it|this|that) means for|"
    r"what (?:does|would|could) (?:this|that|it) mean for|"
    r"how (?:could|can|might|would|does) (?:this|it|that) affect)\b", re.I)
SCORE_FIELD = re.compile(r"\b(?:cvss|scores?|severity|severe)\b", re.I)
ANALYSIS = re.compile(
    r"\b(?:explain|analy[sz]e|analysis|summari[sz]e|summar[yi]|compare|comparison|elaborate|expand|tell me more|"
    rf"relate\w*|mean\w*|{IMPACT_TERM}|cause|why|how|plain (?:english|language)|break .*down)\b", re.I)
FOLLOWUP = re.compile(
    r"\b(?:that one|this one|the previous one|those (?:two|records)|both of them|"
    r"(?:this|that|the same|the previous) (?:cve|vulnerability|technique|outcome|record|one))\b"
    r"|^(?:(?:and|so|also|then)\s+)?(?:explain|expand on|summarize|analyze|compare|"
    r"tell me (?:more )?about|what about|how about|how (?:does|did)|what (?:does|is)|"
    r"is|was|does|did|can|could|would|how (?:do|can|should) (?:i|we) (?:fix|mitigate))\s+"
    r"(?:it|its|this|that|them|those|these|both|all of them)\b"
    r"|\b(?:it|that|this) (?:listed|included|related|affect|work|mean)\b"
    r"|^(?:are|were|explain|compare|summarize) (?:them|both|those|these)\b"
    r"|^(?:what|which) versions? (?:is|are|was|were) affected[ ?.!]*$"
    r"|^(?:(?:and|also|so|then) )?(?:(?:what(?:'s| is| was| are| were)|what about|show|give me) (?:the |its )?)?"
    rf"(?:{IMPACT_TERM}|severity|(?:base |cvss )?score|kev status|mitigations?|affected versions?|references|"
    r"explain further|tell me more|continue|elaborate|why|explain more)[ ?.!]*$", re.I)

RECORD_REFERENCE = re.compile(
    r"\b(?:it|its|them|their|(?:the|this|that|these|those|both)\s+"
    r"(?:(?:active|current|last|previous|prior|same|selected)\s+)?"
    r"(?:cves?|vulnerabilit(?:y|ies)|vulns?|flaws?|issues?|bugs?|records?|techniques?|outcomes?))\b", re.I)


# Only a small vocabulary of record attributes can inherit a previous subject.
# A new noun in "explain this firewall rule" starts a fresh technical question.
FOLLOWUP_TERMS = set("""
    one ones same last previous prior two three four all them s 1 2 3 4 again anythin so then
    compare comparison summarize analyze expand elaborate further continue plain english language
    severity severe score base status listed published modified date added action required affected versions
    references impact impacts effects effect consequences consequence implications implication cause caused technical work works
    mean means risk risks pose poses matter significance important potential their active current selected
    available availability confidentiality integrity affect happen wrong practice practical
    business operational operations system systems users application applications organization
    software program programs service services customers data
    vuln vulns flaw flaws issue issues bug bugs
    mitigation mitigations mitigate remediate remediation patch patches patched fix fixes fixed
    exploit exploitation exploited
    vulnerability vulnerabilities difference different security assessment together
    sentences sentence briefly short terms simpler simple please analysis summarize both
""".split())


def refers_to_record(question):
    question = " ".join(question.replace("’", "'").split())
    if re.match(r"^(?:find|search|list|look up)\b", question, re.I):
        return False
    if re.fullmatch(rf"(?:define (?:an? )?|(?:what is|explain) an? ){IMPACT_TERM}[?.! ]*", question, re.I):
        return False
    # In "Does it affect Windows?", Windows is the object of the question.
    if re.match(r"^(?:(?:and|also|so|then) )?(?:does|could|can|would|did) "
                r"(?:it|(?:this|that|the) (?:vulnerability|cve)) affect\b", question, re.I):
        return True
    if not (FOLLOWUP.search(question) or RECORD_REFERENCE.search(question)):
        if not IMPACT_QUESTION.search(question) or NIST_WORDS.search(question) or MITRE_WORDS.search(question):
            return False
    if re.search(r'["“][^"”]+["”]', question):
        return False
    return set(keywords(question)) <= FOLLOWUP_TERMS
