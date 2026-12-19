"""Wizard preset catalog shared with the UI setup wizards.

The canonical file is ``frontend/src/wizards/presets.json``. The image copies it
next to this module as ``wizard_presets.json``; local runs and tests read it from
the repo checkout.
"""

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
_CANDIDATES = (
    _HERE / "wizard_presets.json",
    _HERE.parent / "frontend" / "src" / "wizards" / "presets.json",
)


@lru_cache(maxsize=1)
def load() -> dict[str, Any]:
    for path in _CANDIDATES:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
    raise FileNotFoundError("Wizard presets not found; looked in: " + ", ".join(str(p) for p in _CANDIDATES))


def wizard_name(name: str) -> str:
    return f"{load()['namePrefix']}{name}"
