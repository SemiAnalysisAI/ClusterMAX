"""Helpers for normalizing Kubernetes resource quantities."""

from __future__ import annotations

import math
import re
from typing import Any


def kubernetes_memory_gib(value: Any) -> float:
    """Convert a Kubernetes memory quantity to GiB, or zero when unknown."""
    text = str(value).strip()
    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)(Ki|Mi|Gi|Ti|Pi|Ei)?", text, re.I)
    if not match:
        # Decimal suffixes are case-sensitive: m is milli and M is mega.
        match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)([mkMGTPE]|[eE][+-]?[0-9]+)", text)
        if not match:
            return 0.0
        number, suffix = match.groups()
        exponent = {"m": "e-3", "k": "e3", "M": "e6", "G": "e9", "T": "e12", "P": "e15", "E": "e18"}
        amount, unit = float(number + exponent.get(suffix, suffix)), ""
    else:
        amount = float(match.group(1))
        unit = (match.group(2) or "").lower()
    scale = {
        "": 1 / (1024**3),
        "ki": 1 / (1024**2),
        "mi": 1 / 1024,
        "gi": 1,
        "ti": 1024,
        "pi": 1024**2,
        "ei": 1024**3,
    }
    gib = amount * scale[unit]
    # Overflow is unknown, not inf.
    return gib if math.isfinite(gib) else 0.0
