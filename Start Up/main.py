"""EVIL AI: local catalog retrieval with optional loopback-only Qwen commentary."""
import http.client
import json
import re
import sqlite3
from contextlib import closing

from analysis.analysis_workflows import (GENERAL_PROMPT, check_model_answer, checked_points,
                                evidence_fallback, make_analysis_messages)
from analysis.cve_answers import cve_source, explain_cve
from database.framework_db import print_verified_frameworks
from core.query import DASHES, ID_TOKEN, SCORE_FIELD
from core.retrieval import Result, resolve
from core.scope_filter import REFUSAL, in_scope
from core.session_memory import RECENT_TURNS, Memory
from interface.verified_output import cvss_line, print_verified_records
from database.vulnerability_db import build_search_index

VERSION = "3.1"
MODEL = "huihui_ai/qwen2.5-abliterate:3b"
CONTEXT_SIZE = 4096
REQUEST_TIMEOUT = 120
OLLAMA_PORT = 11434
LOGO = r"""___________     .__.__       _____  .___
\_   _____/__  _|__|  |     /  _  \ |   |
 |    __)_\  \/ /  |  |    /  /_\  \|   |
 |        \\   /|  |  |__ /    |    \   |
/_______  / \_/ |__|____/ \____|__  /___|
        \/                        \/"""

COMMAND_HELP = (
    ("status", "Show the current settings and active records."),
    ("history", f"Show the last {RECENT_TURNS} saved questions and their results."),
    ("source / sources", "Show the local sources used for the last question."),
    ("record", "Show the full entry for the active ID or IDs."),
    ("index", "Build the optional CVE name-search index."),
    ("reset", "Release active records and keep saved history."),
    ("clear", "Erase recall and conversation history after typing YES."),
    ("help", "Show this command guide."),
    ("exit / quit", "Close EVIL AI and keep saved history."),
)


def print_status(memory):
    print(f"Version - {VERSION}")
    print(f"[SYSTEM] - Model Name: {MODEL}")
    print(f"[SYSTEM] - Previous Messages: {len(memory.recent)} (saved prompts, up to {RECENT_TURNS})")
    print(f"[SYSTEM] - Active IDs: {', '.join(memory.focus) or 'none'}")
    print(f"[SYSTEM] - Context Window: {CONTEXT_SIZE:,} tokens | Local Ollama")
    print("[SYSTEM] - Local Lookup: NVD, CISA KEV, MITRE ATT&CK, NIST CSF 2.0")


def print_commands():
    print("Commands")
    for command, description in COMMAND_HELP:
        print(f"  {command:<18}{description}")


def ask_evil_ai(messages, *, json_output=False, count=1):
    options = {"num_ctx": CONTEXT_SIZE, "num_predict": 128 + 96 * count,
               "temperature": 0.1, "repeat_penalty": 1.15}
    payload = {"model": MODEL, "messages": messages, "options": options, "stream": False}
    if json_output:
        payload["format"] = "json"
    # HTTPConnection uses this literal loopback address without proxies or redirects.
    with closing(http.client.HTTPConnection("127.0.0.1", OLLAMA_PORT, timeout=REQUEST_TIMEOUT)) as conn:
        conn.request("POST", "/api/chat", body=json.dumps(payload).encode(),
                     headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise OSError(f"Ollama HTTP {response.status}: {response.reason}")
        raw = response.read(65537)
    if len(raw) > 65536:
        raise ValueError("Ollama response exceeded the size limit")
    content = json.loads(raw)["message"]["content"]
    if not isinstance(content, str):
        raise ValueError("Ollama returned no text")
    return content


def trim_at_repetition(text, min_phrase_words=11):
    words = list(re.finditer(r"\b[\w'-]+\b", text))
    tokens = [word.group().lower() for word in words]
    seen = {}
    for i in range(len(words) - min_phrase_words + 1):
        phrase = tuple(tokens[i:i + min_phrase_words])
        previous = seen.setdefault(phrase, i)
        if i - previous >= min_phrase_words:
            return text[:words[i].start()].rstrip(), True
    return text.strip(), False


def deduplicate_sentences(text):
    sentences = re.split(r"(?<=[.!?])\s+", text.strip())
    unique = {}
    for sentence in sentences:
        unique.setdefault(" ".join(sentence.lower().split()), sentence)
    return " ".join(unique.values()), len(sentences) - len(unique)


def clean_commentary(text):
    text, cut = trim_at_repetition(text)
    text, repeats = deduplicate_sentences(text)
    return text, cut, repeats


def _explain(question, cves, other, ask):
    messages, _ = make_analysis_messages(question, cves, other)
    records = cves + other
    raw = ask(messages, json_output=True, count=len(records))
    answer = checked_points(raw, records, question)
    if answer:
        print("[Qwen interpretation]\n" + answer)
    else:
        print("[Local evidence] Qwen's explanation did not pass the citation checks.")
        if any(len(r.get("description", "")) > 1000 for r in records):
            print(evidence_fallback(cves, other, question))


def respond(question, focus=(), ask=None):
    if ask is None:
        ask = ask_evil_ai
    allowed, _ = in_scope(question)
    if not allowed:
        print(REFUSAL)
        return Result("blocked")
    if len(question) > 2200:
        result = Result("message", "Please split this question so each lookup fits the local model's context.")
    else:
        try:
            result = resolve(question, focus)
        except (OSError, sqlite3.Error, ValueError) as error:
            result = Result("message", f"Could not read local evidence: {error}")
    if result.cve_view:
        result.sources = []
        multiple = len(result.records) > 1
        prompt = ID_TOKEN.sub("the selected CVE", question.translate(DASHES)) if multiple else question
        for record in result.records:
            source = f"{record['cve_id']} / {cve_source(record)}"
            result.sources.append(source)
            if result.cve_view in {"score", "explain"} or SCORE_FIELD.search(question):
                print(f"[{record['cve_id']}] {cvss_line(record)}")
            elif multiple:
                print(f"[{record['cve_id']}]")
            if result.cve_view == "score":
                print(f"Source: {source}")
            else:
                explain_cve(prompt, record, result.cve_view, ask)
        return result
    for r in result.records:
        if "cve_id" in r:
            print_verified_records([r])
        else:
            print_verified_frameworks([r])
    if result.message:
        print(result.message)
    if result.sources and result.kind == "overview":
        print("Source: " + ", ".join(result.sources))
    try:
        if result.analyze:
            cves = [r for r in result.records if "cve_id" in r]
            other = [r for r in result.records if "cve_id" not in r]
            _explain(question, cves, other, ask)
        elif result.kind == "general" and result.notes:
            notes = [{"id": f"note-{i}", "type": "note", "name": r["file"], "description": r["text"]}
                     for i, r in enumerate(result.notes, 1)]
            for record, source in zip(notes, result.sources):
                print(f"[{record['id']}] {source}")
            print(evidence_fallback([], notes, question))
            _explain(question, [], notes, ask)
        elif result.kind == "general":
            messages = [{"role": "system", "content": GENERAL_PROMPT},
                        {"role": "user", "content": question}]
            answer, _, _ = clean_commentary(ask(messages))
            ok, _ = check_model_answer(answer, [])
            if ok:
                print("[Qwen | general guidance, no local match]\n" + answer)
            else:
                print("No local evidence supports a displayable answer. Try a name or exact ID.")
    except (OSError, http.client.HTTPException, KeyError, TypeError, ValueError) as error:
        print(f"[Ollama unavailable] {error}. Local catalog lookup is available.")
    return result


def main():
    memory = Memory()
    memory.load()
    sources = []
    print("=" * 74)
    print(LOGO)
    print_status(memory)
    print("-" * 74)
    print_commands()
    print("=" * 74)
    while True:
        try:
            question = input("\nEVIL AI > ").strip()
            cmd = question.casefold()
            if cmd in {"exit", "quit"}:
                break
            if not cmd:
                continue
            if cmd == "status":
                print_status(memory)
            elif cmd == "help":
                print_commands()
            elif cmd == "history":
                for prompt, outcome in memory.recent:
                    print(f"> {prompt}\n  {outcome}")
                if not memory.recent:
                    print("No recent questions.")
            elif cmd in {"source", "sources"}:
                print("\n".join(sources) or "No sources for the last question.")
            elif cmd == "record":
                if memory.focus:
                    sources = respond("record " + ", ".join(memory.focus)).sources
                else:
                    print("Enter a CVE, NIST or ATT&CK ID to open a record.")
            elif cmd == "index":
                print("Preparing the SQLite name index. The first build may take a moment.", flush=True)
                try:
                    print(build_search_index())
                except sqlite3.OperationalError as error:
                    print(f"Could not build the optional index: {error}. "
                          "An existing CVE database also supports ordinary name search.")
            elif cmd == "reset":
                memory.focus = ()
                sources = []
                memory.save()
                print("Active record cleared. Recent questions are available in history.")
            elif cmd == "clear":
                if input("Erase saved recall and the old conversation.json transcript? Type YES: ").strip() == "YES":
                    memory.clear()
                    sources = []
                    print("Saved recall and conversation history erased.")
                else:
                    print("Cancelled.")
            else:
                result = respond(question, memory.focus)
                sources = result.sources
                if result.kind == "blocked":
                    if memory.focus:
                        memory.focus = ()
                        memory.save()
                else:
                    summary = ", ".join(result.focus) or result.message.split("\n")[0] or result.kind
                    memory.remember(question, summary, result.focus)
        except (EOFError, KeyboardInterrupt):
            break
        except (OSError, sqlite3.Error) as error:
            print(f"[Local file or database] {error}")
    print("Goodbye.")


if __name__ == "__main__":
    main()
