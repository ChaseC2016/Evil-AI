"""Small local session state. Saved conversation text is never model input."""
import json
import os
from collections import deque
from pathlib import Path
from tempfile import NamedTemporaryFile

from core.query import CVE_ID, FUNCTIONS, MITRE_ID, NIST_ID

MEMORY_DIR = Path(__file__).resolve().parents[1] / "memory"
RECENT_TURNS = 3


class Memory:
    def __init__(self, directory=MEMORY_DIR):
        self.path = directory / "recall.json"
        self.focus = ()
        self.recent = deque(maxlen=RECENT_TURNS)

    def load(self):
        self.focus = ()
        self.recent.clear()
        try:
            if self.path.stat().st_size > 24_000:
                raise ValueError("recall file exceeds the expected size")
            state = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(state, dict) or state.get("version") != 1:
                raise ValueError("unrecognized recall format")
            ids = state.get("focus")
            if not isinstance(ids, list) or len(ids) > 4 or not all(
                isinstance(i, str) and (i in FUNCTIONS or CVE_ID.fullmatch(i)
                                        or NIST_ID.fullmatch(i) or MITRE_ID.fullmatch(i)) for i in ids
            ):
                raise ValueError("invalid identifiers in recall file")
            recent = state.get("recent")
            if not isinstance(recent, list):
                raise ValueError("invalid recall history")
            for entry in recent[-RECENT_TURNS:]:
                if isinstance(entry, list) and len(entry) == 2 and all(isinstance(x, str) for x in entry):
                    self.recent.append((entry[0][:240], entry[1][:240]))
            self.focus = tuple(dict.fromkeys(ids))
        except FileNotFoundError:
            pass
        except (ValueError, OSError, RecursionError) as error:
            print(f"[Memory] Starting with empty recall: {error}")

    def remember(self, question, outcome, focus=()):
        self.focus = tuple(focus)
        self.recent.append((question[:240], outcome[:240]))
        self.save()

    def save(self):
        self.path.parent.mkdir(exist_ok=True, parents=True)
        state = {"version": 1, "focus": self.focus, "recent": list(self.recent)}
        handle = NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.path.parent,
                                    prefix="recall-", suffix=".tmp", delete=False)
        temporary = Path(handle.name)
        try:
            with handle:
                json.dump(state, handle, ensure_ascii=False)
            os.replace(temporary, self.path)
        finally:
            temporary.unlink(missing_ok=True)

    def clear(self):
        self.focus = ()
        self.recent.clear()
        self.path.unlink(missing_ok=True)
        self.path.with_name("conversation.json").unlink(missing_ok=True)
