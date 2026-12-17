# SPDX-FileCopyrightText: 2026 Taeyong Kang and qaechi-security contributors
#
# SPDX-License-Identifier: Apache-2.0

"""Cover ID numbers for storage or display. This cannot be undone."""

from __future__ import annotations

from collections.abc import Iterable

from .detect import DEFAULT_KINDS, Match, find

# Letters and digits left readable at the front, enough to tell two numbers apart.
_KEEP = {"rrn": 7, "frn": 7, "brn": 5, "crn": 6, "phone": 3, "card": 4, "account": 3,
         "passport": 1, "license": 2, "email": 1, "secret": 0}


def _cover(match: Match) -> str:
    head, at, domain = match.text.partition("@") if match.kind == "email" else (match.text, "", "")
    keep = _KEEP[match.kind]
    out = []
    for ch in head:
        if not ch.isalnum():
            out.append(ch)
        elif keep:
            keep -= 1
            out.append(ch)
        else:
            out.append("*")
    return "".join(out) + at + domain


def mask(text: str, kinds: Iterable[str] = DEFAULT_KINDS) -> str:
    """`text` with the matches of `kinds` covered: `900101-1******`.

    The length does not change, so offsets into the text stay valid.
    """
    out, at = [], 0
    for m in find(text, kinds):
        out += text[at:m.start], _cover(m)
        at = m.end
    return "".join(out) + text[at:]
