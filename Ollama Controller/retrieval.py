"""Resolve a user question before deciding whether it needs an explanation."""
from dataclasses import dataclass, field
import re
import sqlite3

import database.framework_db as framework_db
import database.vulnerability_db as vulnerability_db
from core.knowledge import search_knowledge
from core.query import (ANALYSIS, CVE_WORDS, DASHES, FOLLOWUP, ID_TOKEN, IMPACT_QUESTION, IMPACT_TERM,
                   MITRE_WORDS, NIST_WORDS, SCORE_FIELD, VULN_WORDS, identifiers, keywords,
                   phrase_pattern, product_phrase, refers_to_record, words)

DB_ERRORS = (OSError, sqlite3.Error, ValueError)
GENERAL_INTRO = ("I look up CVEs, CISA KEV, MITRE ATT&CK and NIST CSF 2.0 offline. "
                 "Give me an ID, a vulnerability name, or a cybersecurity question.")
FIELDS = re.compile(r"\b(?:kev|cvss|severity|severe|critical|high|medium|low|dangerous|exploited|base score|published|modified|references|"
                    r"affected versions?|mitigat\w*|remediat\w*|patch(?:ed|es)?|fix(?:ed|es)?|date added|required action)\b", re.I)
BARE_NAME = re.compile(r"^(?:(?:what is|what about|tell me about)\s+(?:the\s+)?)?([\w-]+)[?! .]*$", re.I)
COMPARE_PRIOR = re.compile(r"\b(?:compar\w*|versus|vs|different from|difference|same as)\b", re.I)
NOTE_ALIAS = re.compile(r"^\s*(?:#+\s*)?(CVE-\d{4}-\d{4,})\s*[:|–—-]\s*(.{2,180})$", re.I)
ORDINAL = re.compile(r"\b(?:first|second|third|fourth|fifth|last) (?:one|result|match)\b", re.I)
CVE_PREFIX = re.compile(r"\bCVE\s*[-:#]\s*(?=$|[?.!])", re.I)
INTRO = re.compile(r"(?:hi|hello|hey|yo|howdy|sup)(?: evil ai)?|"
                   r"(?:(?:hi|hello|hey)[, ]+(?:evil ai[, ]+)?)?"
                   r"(?:what (?:do|can) you do|who are you|help|about|capabilities)", re.I)


@dataclass
class Result:
    kind: str
    message: str = ""
    records: list = field(default_factory=list)
    sources: list = field(default_factory=list)
    focus: tuple = ()
    notes: list = field(default_factory=list)
    analyze: bool = False
    cve_view: str = ""


def _name_check(question, record):
    """For 'is <ID> <name>?' check the proposed name against that particular record."""
    shape = ID_TOKEN.sub("@", question).strip(" ?!.")
    match = re.fullmatch(r"(?:is|was) (?:the )?@ (?:also )?(?:(?:known as|called|the id for) )?(.+)"
                         r"|(?:is|was) (.+?) (?:also )?@", shape, re.I)
    if not match or FIELDS.search(question) or FOLLOWUP.search(question):
        return "", False
    label = next(part for part in match.groups() if part)
    terms = set(keywords(label, cve="cve_id" in record))
    if not terms:
        return "", False
    ident = record.get("cve_id") or record["id"]
    for field, source in (("name", "framework label"), ("description", "description"),
                          ("kev_name", "CISA KEV name")):
        if terms <= set(words(record.get(field) or "")):
            return f"The local {source} for {ident} contains the requested terms: {', '.join(sorted(terms))}.", True
    if "cve_id" in record:
        for hit in _note_candidates(terms):
            if hit["id"] == ident:
                return f"A heading in {hit['source']} associates {ident} with “{hit['excerpt']}”.", True
    return f"The local evidence for {ident} does not confirm “{label}”.", False

def _records(question, ids, warnings):
    result = Result("records")
    for ident in ids:
        cve = ident.startswith("CVE-")
        try:
            r = vulnerability_db.lookup_cve(ident) if cve else framework_db.lookup_framework(ident)
        except DB_ERRORS as error:
            warnings.append(f"{ident}: could not read the local database ({error}).")
            continue
        result.records.append(r)
        if cve:
            if r["found"]:
                result.sources.append(f"{ident} / {r['source_file']}")
            if r["kev_catalog_available"]:
                result.sources.append(f"{ident} / imported CISA KEV catalog")
        else:
            result.sources.append(f"{ident} / {r['source']}")

    missing = any(r.get("not_found") or (r.get("found") is False and not r.get("kev_listed"))
                  for r in result.records)
    if not missing and len(result.records) == len(ids) == 1 and not warnings:
        note, supported = _name_check(question, result.records[0])
        if supported:
            result.message = note
        elif note:
            warnings.append(note)
    complete = bool(ids) and not warnings and not missing
    if complete and len(ids) <= 4:
        result.focus = tuple(ids)
    has_cve = any(i.startswith("CVE-") for i in ids)
    nist_requested = bool(NIST_WORDS.search(question))
    mitre_requested = bool(MITRE_WORDS.search(question))
    unselected = ((nist_requested and not any(i in framework_db.FUNCTIONS or framework_db.NIST_ID.fullmatch(i)
                                              for i in ids))
                  or (mitre_requested and not any(framework_db.MITRE_ID.fullmatch(i) for i in ids)))
    if not has_cve and re.search(r"\b(?:cvss|kev|severity|score)\b", question, re.I):
        warnings.append("CVSS scores and KEV status apply to CVEs. Supply a CVE ID to check those fields.")
    elif unselected or (not has_cve and CVE_WORDS.search(question)):
        warnings.append("These sources do not establish a framework mapping. Search the other catalog "
                        "by topic, or give both IDs to compare their source descriptions.")
    if len(ids) > 4:
        warnings.append("For a model explanation or follow-up, select up to four of these IDs.")
    if has_cve and any(not i.startswith("CVE-") for i in ids):
        result.message = "These are independent catalog records. Their presence establishes no official mapping."
    if warnings:
        result.message = "\n".join(filter(None, (result.message, *warnings)))
    result.analyze = (complete and not warnings and bool(ANALYSIS.search(question))
                      and all(r.get("description") for r in result.records)
                      and (not FIELDS.search(question) or bool(re.search(rf"\b(?:cause|{IMPACT_TERM}|compare|relate\w*)\b",
                                                                         question, re.I))))
    if result.focus and all(ident.startswith("CVE-") for ident in result.focus) and not result.message:
        subject = ID_TOKEN.sub(" ", question.translate(DASHES)).strip(" ?!.,:").casefold()
        if IMPACT_QUESTION.search(subject):
            result.cve_view = "impact"
        elif len(result.focus) > 1:
            return result
        elif SCORE_FIELD.search(subject) and set(keywords(subject)) <= {
            "score", "scores", "base", "severity", "severe", "rating", "s", "vulnerability",
        }:
            result.cve_view = "score"
        elif result.records[0]["found"] and (result.analyze or subject in (
            "", "what is", "what was", "tell me about", "describe",
        )):
            result.cve_view = "explain"
    return result


def _note_candidates(terms, phrase=()):
    """Local notes can name a CVE on a heading line. Reopen its ID before offering it."""
    required = set(terms)
    exact_name = phrase_pattern(phrase)
    matches = {}
    for hit in search_knowledge(" ".join(terms)):
        for line in hit["text"].splitlines():
            heading = NOTE_ALIAS.fullmatch(line)
            if (heading and required.issubset(words(heading[2]))
                    and (not exact_name or exact_name.search(heading[2]))):
                ident = heading[1].upper()
                if ident not in matches:
                    record = vulnerability_db.lookup_cve(ident)
                    if record["found"] or record["kev_listed"]:
                        matches[ident] = {"id": ident, "excerpt": heading[2], "source": hit["file"]}
    return list(matches.values())


def _candidates(question, domains):
    cve = domains == "cve"
    terms = keywords(question, cve=cve)
    phrase = product_phrase(question) if cve else ()
    terms = tuple(dict.fromkeys((*terms, *phrase)))
    if not 1 <= len(terms) <= 10:
        return Result("message", "Give a specific product, vulnerability name, framework topic, or complete ID.")
    try:
        if cve:
            headings = _note_candidates(terms, phrase)
            ids = {h["id"] for h in headings}
            catalog_hits = vulnerability_db.search_cves(terms, phrase=phrase)
            hits = (headings + [h for h in catalog_hits if h["id"] not in ids])[:5]
        else:
            hits = [{"id": r["id"], "excerpt": f"{r['name']} | {r['description'] or ''}"[:280],
                     "source": r["source"]} for r in framework_db.search_frameworks(question)]
    except DB_ERRORS as error:
        return Result("message", f"Could not search the local {domains} database: {error}")
    catalog = "NVD descriptions, KEV names/products and named local notes" if cve else "the requested local framework catalogs"
    label = ('"' + " ".join(phrase) + '"') if phrase and set(phrase) == set(terms) else " + ".join(terms)
    if not hits:
        return Result("message", f"No match for {label} in {catalog}. "
                      "Try a different spelling, product name, or a complete ID.", sources=[catalog])
    lines = [f"Candidates for {label}. Enter an ID to open its record."]
    for r in hits:
        lines.append(f"{r['id']} [{r['source']}] {r['excerpt']}")
    return Result("candidates", "\n".join(lines), sources=[f"{r['id']} / {r['source']}" for r in hits])


def resolve(question, focus=()):
    """All record paths are local. Only an exact, successful selection can set focus."""
    valid, invalid = identifiers(question)
    if invalid or CVE_PREFIX.search(question):
        warnings = ["Incomplete or malformed ID: " + ", ".join(invalid or ["CVE"]) +
                    ". Supply its full identifier."]
        return _records(question, valid, warnings) if valid else Result("message", warnings[0])
    if valid:
        comparing_prior = re.search(r"\b(?:this one|that one|previous|prior|it (?:with|to)|with it)\b",
                                    question, re.I)
        if len(valid) == 1 and comparing_prior and COMPARE_PRIOR.search(question):
            if not focus:
                return _records(question, valid, ["Supply both IDs to compare records."])
            valid = list(dict.fromkeys([*focus, *valid]))
        return _records(question, valid, [])
    if INTRO.fullmatch(question.strip(" !?.,").strip()):
        return Result("message", GENERAL_INTRO)
    if ORDINAL.search(question):
        return Result("message", "Enter the exact ID from the candidate list.")
    framework = bool(NIST_WORDS.search(question) or MITRE_WORDS.search(question))
    if NIST_WORDS.search(question) and re.search(r"\bfunctions\b", question, re.I) and not (
        FOLLOWUP.search(question) or set(keywords(question)) - {"six", "6", "all", "core", "names"}
    ):
        try:
            rows = framework_db.nist_functions()
        except DB_ERRORS as error:
            return Result("message", f"Could not read the NIST functions: {error}")
        return Result("overview", "\n".join(f"{r['id']}  {r['name']}" for r in rows),
                      sources=[framework_db.NIST_SOURCE])

    followup = refers_to_record(question)
    if FOLLOWUP.search(question) and COMPARE_PRIOR.search(question) and not followup:
        return Result("message", "Give the two exact IDs to compare those subjects.")
    if followup:
        if not focus:
            return Result("message", "Which record do you mean? Enter an exact CVE, NIST or ATT&CK ID. "
                          "After a search, choose an ID from the results.")
        if (VULN_WORDS.search(question) or CVE_WORDS.search(question)) and not any(
            ident.startswith("CVE-") for ident in focus
        ):
            return Result("message", f"Which CVE do you mean? The active IDs are {', '.join(focus)}.",
                          focus=tuple(focus))
        if len(focus) > 1 and not re.search(r"\b(?:all|both|them|those|these|compare)\b", question, re.I):
            return Result("message", f"Which record do you mean? Choose from {', '.join(focus)}.",
                          focus=tuple(focus))
        return _records(question, focus, [])
    if re.fullmatch(r"(?:what (?:is|are)|define|explain) (?:an? |the )?cves?[?.! ]*", question, re.I):
        return Result("message", "A CVE ID identifies a publicly disclosed vulnerability. "
                      "Use an ID for its local record or a product name to search for candidates.")
    if framework:
        if not keywords(question) and re.match(r"^(?:what (?:is|are)|explain|describe)\b", question, re.I):
            if NIST_WORDS.search(question) and not MITRE_WORDS.search(question):
                return Result("overview", "NIST CSF 2.0 organizes cybersecurity outcomes into functions, "
                              "categories and subcategories. Ask for the six functions or enter a CSF ID.")
            if MITRE_WORDS.search(question) and not NIST_WORDS.search(question):
                return Result("overview", "MITRE ATT&CK describes adversary tactics and techniques. "
                              "Search for a technique name or enter an ATT&CK ID.")
        return _candidates(question, "framework")
    bare = BARE_NAME.fullmatch(question)
    # A short, digit-bearing alias such as php2sell is a plausible catalog lookup.
    # A mixed-case product inside a longer technical question is not sufficient evidence.
    named = bare and re.search(r"[a-z]\d+[a-z]", bare[1], re.I)
    definition = re.match(r"^what is (?:a|an)\b", question, re.I)
    if (named or CVE_WORDS.search(question) or (VULN_WORDS.search(question) and not definition)
            or re.match(r"^(?:search|look\s?up|find)\b", question, re.I)):
        return _candidates(question, "cve")

    # Notes and ordinary technical questions never inherit the previous record.
    terms = set(keywords(question))
    hits = []
    for hit in search_knowledge(question):
        common = terms.intersection(words(hit["text"]))
        if common and len(common) * 3 >= len(terms) * 2:
            hits.append(hit)
    hits = hits[:2]
    return Result("general", notes=hits,
                  sources=[f"{hit['file']} / section {hit['section']}" for hit in hits])
