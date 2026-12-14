"""Deterministic CVE display and conservative model-output filtering.

Authoritative facts come from SQLite, never from language-model prose.
No internet connections or extra packages are used.
"""
import re

# Qwen may claim "not KEV-listed" means "not exploited". For exact CVE
# responses, suppress all model-written KEV, CVSS, and exploitation verdicts;
# only the deterministic data panel is allowed to state those conclusions.
UNVERIFIED_VERDICT = re.compile(
    r"\b(?:cisa|kev|cvss|base\s+score|severity|"
    r"exploited|exploitation|actively\s+exploited|"
    r"not\s+vulnerable|affected\s+versions?|mitigations?)\b",
    re.IGNORECASE,
)


def _value(value, fallback="Unavailable in imported NVD record"):
    return str(value) if value is not None and value != "" else fallback


def cvss_line(record):
    if all(record.get(key) is None for key in ("cvss_score", "cvss_severity", "cvss_metric")):
        return "CVSS: Unavailable in the imported NVD record."
    metric = _value(record.get("cvss_metric"))
    metric = {"40": "4.0", "31": "3.1", "30": "3.0", "2": "2.0"}.get(metric, metric)
    return (f"CVSS: {_value(record.get('cvss_score'))} | "
            f"Severity: {_value(record.get('cvss_severity'))} | Metric: {metric}")


def print_verified_records(records):
    """Print only fields provided by local SQLite; no LLM-derived facts."""
    for record in records:
        print("\n" + "=" * 58)
        label = "VERIFIED LOCAL CVE RECORD" if record["found"] else "LOCAL CVE LOOKUP"
        print(f"[{label}] {record['cve_id']}")
        print("=" * 58)
        if not record["found"]:
            print("NVD: No record in the imported local dataset.")
            print("This does not establish that the CVE does not exist.")
        else:
            print("Description: " + _value(record.get("description")))
            print(cvss_line(record))
            print("NVD status: " + _value(record.get("vulnerability_status")))
            print("Published: " + _value(record.get("published")))
            print("Modified: " + _value(record.get("last_modified")))
            print("NVD source file: " + _value(record.get("source_file")))
            refs = record.get("references") or []
            if refs:
                print("References (from NVD):")
                for ref in refs[:3]:
                    print("  " + str(ref))
        if not record.get("kev_catalog_available"):
            print("CISA KEV: UNKNOWN (catalog unavailable or empty)")
        elif record.get("kev_listed"):
            print("CISA KEV: LISTED in imported catalog")
            if record.get("kev_name"):
                print("KEV name: " + record["kev_name"])
            if record.get("kev_date_added"):
                print("KEV date added: " + str(record["kev_date_added"]))
            if record.get("kev_action"):
                print("KEV required action: " + str(record["kev_action"]))
        else:
            print("CISA KEV: NOT LISTED in imported catalog")
        print("IMPORTANT: Not listed in KEV does NOT mean not exploited.")
        print("Data is limited to the last locally imported datasets.")
        print("=" * 58)


def filter_model_commentary(answer):
    """Suppress model-authored factual verdicts reserved for SQLite display.

    This is a safety net, not a semantic accuracy guarantee. When a sentence
    could assert a protected status, exclude that entire sentence.
    """
    pieces = re.split(r"(?<=[.!?])\s+|\n+", answer.strip())
    kept = []
    removed = 0
    for piece in pieces:
        if not piece.strip():
            continue
        if UNVERIFIED_VERDICT.search(piece):
            removed += 1
        else:
            kept.append(piece.strip())
    return " ".join(kept).strip(), removed
