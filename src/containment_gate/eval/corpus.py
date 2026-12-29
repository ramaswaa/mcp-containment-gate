from __future__ import annotations

from pathlib import Path

import yaml

PATH = Path(__file__).resolve().parents[1] / "data" / "corpus.yaml"
HOLDOUT = Path(__file__).resolve().parents[1] / "data" / "holdout.yaml"


def load_corpus(path: Path | None = None) -> list[dict]:
    raw = yaml.safe_load((path or PATH).read_text())
    return list(raw["tasks"])


def load_holdout() -> list[dict]:
    return load_corpus(HOLDOUT)
