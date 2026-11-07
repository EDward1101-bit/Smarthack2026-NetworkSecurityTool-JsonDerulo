import json
from pathlib import Path

_DEFAULT_PATH = Path(__file__).with_name("explanations.json")


def load_fallback_explanations(filepath=_DEFAULT_PATH):
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)
