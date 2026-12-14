"""Offline document retrieval for EVIL AI. Standard library only."""
import re
from collections import Counter
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
KNOWLEDGE_DIR = BASE_DIR / "knowledge"
SUPPORTED = {".txt", ".md"}
STOPWORDS = frozenset("a an the and or but if for to of on in with is are was were be been about what how why who when where do does did it its this that these those tell me explain please from into give show you your i my we our as by at not can could would should".split())

def tokens(text):
    """Retain CVE identifiers and technical words while ignoring common filler."""
    return [w for w in re.findall(r"[a-z0-9]+(?:[-_.][a-z0-9]+)*", text.lower()) if w not in STOPWORDS and len(w) > 1]

def chunks(text, max_chars=1050, overlap=150):
    """Break files into context-sized overlapping sections."""
    text = text.strip()
    if not text:
        return
    position = 0
    while position < len(text):
        end = min(position + max_chars, len(text))
        if end < len(text):
            boundary = max(text.rfind("\n", position + max_chars // 2, end), text.rfind(". ", position + max_chars // 2, end))
            if boundary > position:
                end = boundary + 1
        yield text[position:end].strip()
        if end >= len(text):
            break
        position = max(position + 1, end - overlap)

def search_knowledge(query, limit=3):
    """Return best-matching local passages. Never contacts the internet."""
    if not KNOWLEDGE_DIR.is_dir():
        return []
    query_terms = Counter(tokens(query))
    if not query_terms:
        return []
    hits = []
    for file in sorted(KNOWLEDGE_DIR.rglob("*")):
        if not file.is_file() or file.suffix.lower() not in SUPPORTED:
            continue
        # Don't follow symlinks outside the knowledge folder.
        if not file.resolve().is_relative_to(KNOWLEDGE_DIR.resolve()):
            continue
        try:
            text = file.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError):
            continue
        for index, passage in enumerate(chunks(text), start=1):
            words = Counter(tokens(passage))
            overlap = set(query_terms) & set(words)
            if not overlap:
                continue
            score = sum(min(words[w], 3) * (3 if ("-" in w or any(c.isdigit() for c in w)) else 1) for w in overlap)
            # Require more than one matching term for broad questions.
            if len(query_terms) >= 3 and len(overlap) == 1 and score < 3:
                continue
            hits.append({"file": str(file.relative_to(KNOWLEDGE_DIR)), "section": index, "text": passage, "score": score})
    hits.sort(key=lambda x: (-x["score"], x["file"], x["section"]))
    return hits[:limit]

def format_evidence(hits):
    if not hits:
        return ""
    return "\n\n".join(f"[LOCAL SOURCE: {h['file']} | section {h['section']}]\n{h['text']}" for h in hits)
