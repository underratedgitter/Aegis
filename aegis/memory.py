"""Ranks past incidents by the words they share with a new one (BM25, no model)."""

from __future__ import annotations

import re
from collections import Counter
from math import log
from typing import Final

# The usual BM25 constants: how fast repeats of a word stop counting, and how much long texts
# are marked down.
K1: Final = 1.5
B: Final = 0.75

# One word in common ("checkout", say) is a coincidence, not a related incident.
MIN_SHARED_TERMS: Final = 2

STOP_WORDS: Final = {
    "an", "and", "are", "as", "at", "be", "been", "but", "by", "for", "from", "had", "has", "have",
    "in", "into", "is", "it", "its", "no", "not", "of", "on", "or", "over", "so", "than", "that",
    "the", "their", "then", "there", "these", "this", "to", "under", "was", "were", "when", "while",
    "with",
}


def terms(text: str) -> list[str]:
    """The words of a text that carry meaning; names like `checkout_error_rate` are split up."""
    words = re.findall(r"[a-z0-9]+", text.lower())
    return [
        word[:-1] if len(word) > 3 and word.endswith("s") and not word.endswith("ss") else word
        for word in words
        if len(word) > 1 and word not in STOP_WORDS
    ]


def rank(query: str, documents: list[str]) -> list[int]:
    """Indexes of the documents related to the query, best match first; ties keep their order."""
    wanted = set(terms(query))
    counts = [Counter(terms(document)) for document in documents]
    lengths = [count.total() for count in counts]
    average = sum(lengths) / len(lengths) if lengths else 0.0
    containing = Counter(term for count in counts for term in count if term in wanted)

    scores: dict[int, float] = {}
    for index, count in enumerate(counts):
        shared = wanted & count.keys()
        if len(shared) < MIN_SHARED_TERMS:
            continue
        scores[index] = sum(
            log(1 + (len(documents) - containing[term] + 0.5) / (containing[term] + 0.5))
            * count[term] * (K1 + 1)
            / (count[term] + K1 * (1 - B + B * lengths[index] / average))
            for term in sorted(shared)
        )
    return sorted(scores, key=lambda index: scores[index], reverse=True)
