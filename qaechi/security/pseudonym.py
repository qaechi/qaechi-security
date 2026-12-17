# SPDX-FileCopyrightText: 2026 Taeyong Kang and qaechi-security contributors
#
# SPDX-License-Identifier: Apache-2.0

"""Swap ID numbers for placeholders before text goes to a model, and back in its answer."""

from __future__ import annotations

import re
import unicodedata
from collections import Counter
from collections.abc import Iterable

from .detect import DEFAULT_KINDS, KINDS, check_kinds, find

_LITERAL = "TEXT"
_NAMES = "|".join([k.upper() for k in KINDS] + [_LITERAL])
# Placeholders, and what a model may make of one: [RRN 1], [rrn#1], RRN#1, [RRN#1
_LOOSE = re.compile(rf"\[[ \t]*(?:{_NAMES})[ \t]*[#:_-]?[ \t]*[0-9]+[ \t]*\]"
                    rf"|\[?(?<![A-Za-z0-9])(?:{_NAMES})#[0-9]+\]?", re.IGNORECASE)
# A run of letters and digits that may be a number written with or without its hyphens.
_RUN = re.compile(r"[0-9A-Za-z]+(?:[ \t]{0,2}-[ \t]{0,2}[0-9A-Za-z]+)*")


def _bare(number: str) -> str:
    """The number without separators: 110-123-456789 and 110123456789 are the same account."""
    return "".join(c for c in unicodedata.normalize("NFKC", number) if c.isascii() and c.isalnum())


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
        self._known: dict[str, tuple[str, str]] = {}  # bare number -> (name, first placeholder)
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
            if name != _LITERAL:
                self._known.setdefault(_bare(original), (name, placeholder))
        return self._placeholder[key]

    def mask(self, text: str, *, one_way: bool = False) -> str:
        """`text` with each number replaced: the same spelling gets the same placeholder.

        A number this table has seen is replaced wherever it stands, also without the label that
        gave it away the first time. To cover a mention that comes before the labeled one, pass
        every part of the document through once before the pass whose result you use.

        `one_way` gives every spelling of a number one placeholder. Use it when the model should
        compare numbers (900101-1234567 and 9001011234567) and its answer is not restored.
        """
        spans = [(m.start, m.end, m.kind.upper()) for m in find(text, self._kinds)]
        # A document that already says [RRN#1] must not come back with somebody's number in it.
        spans += [(m.start(), m.end(), _LITERAL) for m in _LOOSE.finditer(text)]
        if self._known:
            spans += [(m.start(), m.end(), self._known[bare][0]) for m in _RUN.finditer(text)
                      if (bare := _bare(m[0])) in self._known]
        out, at = [], 0
        # At the same start the longer span wins, so that no digits are left standing.
        for start, end, name in sorted(spans, key=lambda s: (s[0], -s[1])):
            if start < at:
                continue
            placeholder = self._swap(name, text[start:end])
            if one_way and name != _LITERAL:
                placeholder = self._known[_bare(text[start:end])][1]
            out += text[at:start], placeholder
            at = end
        return "".join(out) + text[at:]

    def restore(self, text: str) -> str | None:
        """`text` with the real numbers back, or None when a placeholder was changed or made up."""
        found = _LOOSE.findall(text)
        if any(p not in self._original for p in found):
            return None
        return _LOOSE.sub(lambda m: self._original[m[0]], text)
