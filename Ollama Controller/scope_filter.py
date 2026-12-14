"""Offline, permissive scope filter for EVIL AI.

Only obvious unrelated questions are rejected. This module never calls Ollama
or uses the network. Classification is heuristic, not security enforcement.
"""
import re

REFUSAL = (
    "[SCOPE] EVIL AI specializes in cybersecurity and technical research. "
    "Please ask a cybersecurity, networking, programming, or system administration question."
)

# Explicitly unrelated requests; don't reject a question when it has clear
# cybersecurity relevance (e.g. analysis of phishing in a movie).
UNRELATED = (
    r"\b(the terminal list|amazon prime|prime video|netflix|hulu|disney\+|hbo)\b",
    r"\b(tv show|television series|movie|film|episode|season finale|plot of|cast of|actor|actress)\b",
    r"\b(weather|forecast|horoscope|astrology|celebrity gossip|football scores|basketball scores)\b",
    r"\b(cooking recipe|what should i eat|dating advice|relationship advice)\b",
)

CYBER = (
    r"\bcve\b",  # accepts incomplete CVE references and requests about CVE numbering
    r"\b(?:cve[- ]?\d{4}(?:[- ]?\d{4,})?)\b",
    r"\b(?:cyber(?:security)?|infosec|security|threat|vulnerab\w*|exploit\w*|malware|ransomware|phish\w*|backdoor|zero.day)\b",
    r"\b(?:nist|cisa|mitre|att\s*&?\s*ck|cvss|epss|cwe|capec|owasp|soc|siem|yara|sigma|stig|scap)\b",
    r"\b(?:penetration test|pentest|red team|blue team|incident response|forensic\w*|ioc|buffer overflow|sql injection|xss|csrf)\b",
    r"\b(?:firewall|ids|ips|wireshark|nmap|metasploit|burp|kali|port scan|packet capture|authentication|ssh|tls)\b",
    r"\b(?:php2shell|p2pshell|web shell|reverse shell|shellcode|payload|c2|command and control)\b",
    r"\b(?:python|powershell|bash|shell script|javascript|typescript|rust|programming|source code|debugging|linux|windows|terminal|command line|cli|operating system|server|database|sqlite|ollama|llm|api)\b",
    r"\b(?:ip address|subnet|network|router|tcp|udp|dns|dhcp|vpn|vmware|virtual machine|logs|patch|mitigat\w*|risk|compliance)\b",
)

GREETING = re.compile(
    r"^(?:(?:hi|hey|hello|yo|sup|howdy|good morning|good afternoon|good evening)\b[!,. ]*)"
    r"(?:evil ai\b[!,. ]*)?(?:what do you do\??|what can you do\??|who are you\??)?$"
    r"|^(?:what (?:do|can) you do|who are you|help|about|capabilities|introduce yourself|what is evil ai)\??$",
    re.I,
)

FOLLOWUP = re.compile(
    r"^(?:and |but |so |then |also |ok |okay )?"
    r"(?:what about|why|how|explain|show me|can you|could you|does it|is it|"
    r"how do i|what next|continue|expand|give an example|how can i fix|"
    r"how to mitigate|what are the steps|what version|which version)\b",
    re.I,
)


def in_scope(query, previous_user_query=None):
    """Return (allowed, reason). Favors acceptance of technical questions."""
    text = " ".join(query.lower().strip().split())
    if not text:
        return False, "empty"
    if GREETING.fullmatch(text):
        return True, "assistant introduction"
    technical = any(re.search(p, text, re.I) for p in CYBER)
    unrelated = any(re.search(p, text, re.I) for p in UNRELATED)
    # Direct requests for TV plots, weather, etc. stay out of scope, but a
    # legitimate question combining a technical topic with fiction is allowed.
    if unrelated:
        # Explicit media/weather requests take precedence over ambiguous words
        # such as "terminal" (which may be a TV title or a shell).
        serious_security = any(re.search(p, text, re.I) for p in CYBER[:7])
        if not serious_security:
            return False, "unrelated topic"
    if technical:
        return True, "technical or cybersecurity topic"
    if previous_user_query and len(text.split()) <= 18 and FOLLOWUP.search(text):
        prior_allowed, _ = in_scope(previous_user_query)
        if prior_allowed:
            return True, "technical follow-up"
    # Uncertain questions are accepted rather than rejected simply because
    # a specialist term is missing from a keyword list.
    if not unrelated:
        return True, "unclassified; accepted for analysis"
    return False, "unrelated topic"
