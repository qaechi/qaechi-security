# SPDX-FileCopyrightText: 2026 Taeyong Kang and qaechi-security contributors
#
# SPDX-License-Identifier: Apache-2.0

"""Swap ID numbers for placeholders before text goes to a model, and back in its answer."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable

from .detect import DEFAULT_KINDS, KINDS, check_kinds, find

_LITERAL = "TEXT"
_NAMES = "|".join([k.upper() for k in KINDS] + [_LITERAL])
# Placeholders, and what a model may make of one: [RRN 1], [rrn#1], RRN#1, [RRN#1
_LOOSE = re.compile(rf"\[[ \t]*(?:{_NAMES})[ \t]*[#:_-]?[ \t]*[0-9]+[ \t]*\]"
                    rf"|\[?(?<![A-Za-z0-9])(?:{_NAMES})#[0-9]+\]?", re.IGNORECASE)


class Pseudonymizer:
    """One table of placeholders. Use one per job, and the same one for every call of that job.

        table = Pseudonymizer()
        answer = ask_model(table.mask(text))
        value = table.restore(answer)      # None: do not trust this answer

    The table holds the real numbers in memory only. Do not pickle, log or store it.
    """

    def __init__(self, kinds: Iterable[str] = DEFAULT_KINDS) -> None:
        self._kinds = check_kinds(kinds)
        self._placeholder: dict[tuple[str, str], str] = {}
        self._original: dict[str, str] = {}
        self._counts: Counter[str] = Counter()

    def __repr__(self) -> str:
        return f"Pseudonymizer(counts={self.counts})"

    def __reduce__(self):
        raise TypeError("a Pseudonymizer holds real ID numbers and cannot be pickled")

    @property
    def counts(self) -> dict[str, int]:
        """Distinct values replaced so far, by kind. Safe to log."""
        return {k: self._counts[k] for k in KINDS if self._counts[k]}

    def _swap(self, name: str, original: str) -> str:
        key = (name, original)
        if key not in self._placeholder:
            self._counts[name.lower()] += 1
            placeholder = f"[{name}#{self._counts[name.lower()]}]"
            self._placeholder[key] = placeholder
            self._original[placeholder] = original
        return self._placeholder[key]

    def mask(self, text: str) -> str:
        """`text` with each number replaced: the same spelling gets the same placeholder."""
        spans = [(m.start, m.end, m.kind.upper()) for m in find(text, self._kinds)]
        # A document that already says [RRN#1] must not come back with somebody's number in it.
        spans += [(m.start(), m.end(), _LITERAL) for m in _LOOSE.finditer(text)]
        out, at = [], 0
        for start, end, name in sorted(spans):
            if start < at:
                continue
            out += text[at:start], self._swap(name, text[start:end])
            at = end
        return "".join(out) + text[at:]

    def restore(self, text: str) -> str | None:
        """`text` with the real numbers back, or None when a placeholder was changed or made up."""
        found = _LOOSE.findall(text)
        if any(p not in self._original for p in found):
            return None
        return _LOOSE.sub(lambda m: self._original[m[0]], text)
