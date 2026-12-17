# SPDX-FileCopyrightText: 2026 Taeyong Kang and qaechi-security contributors
#
# SPDX-License-Identifier: Apache-2.0

"""Find ID numbers, contact details and secrets in text.

A number is judged by its shape, by its check digit, and by the label in front of it
("사업자등록번호: "). Where two kinds share a shape, the label decides first, then the check
digit, and what is still open goes to the kind that does more harm when it leaks.

Full-width digits, typographic dashes and zero-width characters are folded before matching,
and offsets always point into the text as it was given.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Literal

from . import checksum

Level = Literal["confirmed", "pattern", "label"]

KINDS = ("rrn", "frn", "brn", "crn", "phone", "email", "card", "account", "passport",
         "license", "secret")
# Without phone and email: the contact person of a business document is often a field to extract.
DEFAULT_KINDS = tuple(k for k in KINDS if k not in ("phone", "email"))


@dataclass(frozen=True, slots=True)
class Match:
    """`text[start:end]` looks like a `kind`.

    level: `confirmed` (check digit, or shape and label), `pattern` (shape only),
    `label` (no fixed shape; taken for this kind because of the label in front).
    """

    kind: str
    start: int
    end: int
    level: Level
    # Not in repr, so that logging a match does not log the number.
    text: str = field(repr=False)


def check_kinds(kinds: Iterable[str]) -> frozenset[str]:
    if isinstance(kinds, str):
        raise TypeError(f"kinds takes a list of names, not the string {kinds!r}")
    chosen = frozenset(kinds)
    if unknown := sorted(chosen - set(KINDS)):
        raise ValueError(f"unknown kind(s) {', '.join(unknown)}; use {', '.join(KINDS)}")
    return chosen


# --- Text folding -----------------------------------------------------------------------

_DASHES = dict.fromkeys(map(ord, "‐‑‒–—―−﹣－"), "-")
_ZERO_WIDTH = frozenset("­​‌‍⁠﻿")


def _fold(text: str) -> tuple[str, list[int] | None]:
    """Folded text, and for each of its characters the offset in `text` (None: the same)."""
    if text.isascii():
        return text, None
    out: list[str] = []
    offsets: list[int] = []
    for i, ch in enumerate(text):
        if ch in _ZERO_WIDTH:
            continue
        if not ch.isascii():
            ch = ch.translate(_DASHES)
            normal = unicodedata.normalize("NFKC", ch)
            # ㈜ and the like become several characters; they are never part of a number.
            ch = normal if len(normal) == 1 else ch
        out.append(ch)
        offsets.append(i)
    return "".join(out), offsets


# --- Labels -----------------------------------------------------------------------------

def _label(*names: str) -> str:
    """Names as a pattern. Korean forms space labels out (주 민 등 록 번 호)."""
    return "|".join(r"[ \t]*".join(map(re.escape, n)) if not n.isascii() else n for n in names)


def _before(*names: str) -> re.Pattern[str]:
    """The label right before a number: `라벨(설명) : `, a table cell `라벨 | `, or a line break."""
    return re.compile(
        rf"(?:{_label(*names)})[ \t]*(?:\([^()\n]{{0,20}}\))?[ \t]*(?:은|는|이|가)?[\s:|=#]{{0,12}}$",
        re.IGNORECASE)


_NO = r"[ \t]*(?:number|no\.?|#)?"
LABELS = {
    "rrn": _before("주민등록번호", "주민번호", "주민등록", r"resident registration" + _NO, r"\bRRN"),
    "frn": _before("외국인등록번호", "외국인번호", "국내거소신고번호", "거소신고번호",
                   r"(?:alien|foreigner) registration" + _NO),
    "brn": _before("사업자등록번호", "사업자번호", "사업자등록", r"business registration" + _NO),
    "crn": _before("법인등록번호", "법인번호", "법인등록", r"corporate registration" + _NO),
    "phone": _before("전화번호", "전화", "연락처", "휴대폰", "휴대전화", "핸드폰", "팩스",
                     r"\bH\.?P\.?", r"\b(?:tel|phone|mobile|fax)\.?" + _NO),
    "email": _before("이메일", "전자우편", "메일", r"\be-?mail(?:[ \t]+address)?"),
    "card": _before("카드번호", "카드", r"\bcard" + _NO),
    "passport": _before("여권번호", "여권", r"\bpassport" + _NO),
    "license": _before("운전면허번호", "면허번호", "운전면허", "운전면허증",
                       r"driver'?s? licen[sc]e" + _NO),
}
_LABEL_REACH = 64


# --- Shapes -----------------------------------------------------------------------------

_HYPHEN = r"[ \t]{0,2}-[ \t]{0,2}"
# Not inside a longer number, a decimal or an amount.
_START = r"(?<![0-9])(?<![0-9][-.,])"
_END = r"(?![0-9])(?!-[0-9])(?![.,][0-9])"
# A letter in front makes it a document number (INV123-45-67890).
_WORD_START = r"(?<![0-9A-Za-z])(?<![0-9A-Za-z][-.,])"

_PERSON_OR_COMPANY = re.compile(rf"{_START}([0-9]{{6}})({_HYPHEN})?([0-9]{{7}}){_END}")
_BUSINESS = re.compile(
    rf"{_WORD_START}[0-9]{{3}}({_HYPHEN})?[0-9]{{2}}(?(1){_HYPHEN})[0-9]{{5}}{_END}")
_CARD = re.compile(
    rf"{_WORD_START}(?:[0-9]{{4}}([ -])[0-9]{{4}}\1[0-9]{{4}}\1[0-9]{{4}}(?:\1[0-9]{{3}})?"
    rf"|3[0-9]{{3}}([ -])[0-9]{{6}}\2[0-9]{{4,5}}"
    rf"|[0-9]{{13,19}}){_END}")
_PHONE = re.compile(
    rf"{_WORD_START}(?:"
    r"\+82[ -]?(?:\(0\))?(?:1[016789]|2|[3-6][1-5]|70)[ -]?[0-9]{3,4}[ -]?[0-9]{4}"
    r"|01[016789]([ .-]?)[0-9]{3,4}\1[0-9]{4}"
    r"|\(0(?:2|[3-6][1-5])\)[ ]?[1-9][0-9]{2,3}[ -][0-9]{4}"
    r"|0(?:2|[3-6][1-5]|70|50[0-9])([ .)-])[ ]?[1-9][0-9]{2,3}[ .-][0-9]{4}"
    rf"){_END}")
_LICENSE = re.compile(rf"{_WORD_START}(?:1[1-9]|2[0-8])-[0-9]{{2}}-[0-9]{{6}}-[0-9]{{2}}{_END}")
_PASSPORT = re.compile(
    r"(?<![0-9A-Za-z])(?:[A-Za-z]{1,2}[0-9]{7,8}|[A-Za-z][0-9]{3}[A-Za-z][0-9]{4})(?![0-9A-Za-z])")
_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,8}[A-Za-z]{2,24}(?![A-Za-z0-9])")

_ACCOUNT_NUMBER = r"([0-9](?:-?[0-9]){9,15})(?![0-9-])(?![.,][0-9])(?![ \t]*원)"
_BANK = r"[가-힣A-Za-z]{0,10}(?:은행|뱅크|금고|농협|수협|신협|우체국|증권)"
_ACCOUNT_LABELED = re.compile(
    rf"(?:{_label('계좌번호', '계좌')}|\baccount[ \t]*(?:number|no\.?))"
    rf"[ \t]*(?:\([^()\n]{{0,20}}\))?[\s:|=]{{0,12}}"
    rf"(?:(?:{_BANK}|국민|신한|우리|하나|기업|토스|카카오|케이|KB|IBK|NH|SC)[\s:|,)(]{{0,6}})?"
    rf"{_ACCOUNT_NUMBER}", re.IGNORECASE)
_ACCOUNT_BANK = re.compile(rf"{_BANK}[ \t:|,)(]{{1,6}}{_ACCOUNT_NUMBER}")

_SECRET = re.compile(
    r"-----BEGIN (?:[A-Z0-9]{1,12} ){0,3}PRIVATE KEY-----"
    r"(?:[^-]{0,16384}-----END (?:[A-Z0-9]{1,12} ){0,3}PRIVATE KEY-----|[A-Za-z0-9+/=\s]{0,16384})"
    r"|(?<![A-Za-z0-9_-])(?:"
    r"sk-[A-Za-z0-9_-]{20,}"
    r"|(?:AKIA|ASIA)[A-Z0-9]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{36,}"
    r"|github_pat_[A-Za-z0-9_]{40,}"
    r"|AIza[A-Za-z0-9_-]{35}"
    r"|xox[abeprs]-[A-Za-z0-9-]{10,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")(?![A-Za-z0-9_-])")

# First digits and lengths that card networks and Korean domestic cards use.
_CARD_PREFIX = re.compile(
    r"(?:3[47][0-9]{13}|3[0568][0-9]{12}|35[0-9]{14}|4[0-9]{15}|4[0-9]{18}|5[0-9]{15}"
    r"|2[2-7][0-9]{14}|6[0-9]{15,18}|9[0-9]{15})$")

# Which candidate wins where two overlap. Lower is stronger.
_LABELED, _CHECKED, _SHAPED, _NEAR_BANK, _WEAK = range(5)
_Candidate = tuple[int, str, int, int, Level]


def _digits(text: str) -> str:
    return "".join(c for c in text if "0" <= c <= "9")


def _person_or_company(text: str, chosen: frozenset[str]) -> Iterator[_Candidate]:
    for m in _PERSON_OR_COMPANY.finditer(text):
        digits = m[1] + m[3]
        head = text[max(0, m.start() - _LABEL_REACH):m.start()]
        span = (m.start(), m.end())
        labeled = next((k for k in ("rrn", "frn", "crn") if LABELS[k].search(head)), None)
        person = "frn" if digits[6] in "5678" else "rrn"
        if labeled == "crn":
            yield _LABELED, "crn", *span, "confirmed"
        elif labeled:
            # The label names the number even when a digit was misread and the date is wrong.
            yield _LABELED, labeled, *span, "confirmed"
        elif checksum.birth_date(digits):
            checked = checksum.resident(digits)
            if not checked and not m[2]:
                continue  # 13 digits in a row with nothing else to go by
            # 110111-1234567 is a Seoul company and also somebody born on 2011-01-11. Without a
            # label, a kind the caller did not ask for never takes the number from one they did.
            company = checksum.corporate(digits)
            if m[2] and "crn" in chosen and (
                    person not in chosen or (company and not checked)):
                yield (_CHECKED if company else _SHAPED), "crn", *span, (
                    "confirmed" if company else "pattern")
            else:
                yield (_CHECKED if checked else _SHAPED), person, *span, (
                    "confirmed" if checked else "pattern")
        elif m[2]:
            checked = checksum.corporate(digits)
            yield (_CHECKED if checked else _SHAPED), "crn", *span, (
                "confirmed" if checked else "pattern")


def _business(text: str) -> Iterator[_Candidate]:
    for m in _BUSINESS.finditer(text):
        if LABELS["brn"].search(text, max(0, m.start() - _LABEL_REACH), m.start()):
            yield _LABELED, "brn", m.start(), m.end(), "confirmed"
        elif m[1]:
            checked = checksum.business(_digits(m[0]))
            yield (_CHECKED if checked else _WEAK), "brn", m.start(), m.end(), (
                "confirmed" if checked else "pattern")


def _card(text: str) -> Iterator[_Candidate]:
    for m in _CARD.finditer(text):
        digits = _digits(m[0])
        if LABELS["card"].search(text, max(0, m.start() - _LABEL_REACH), m.start()):
            yield _LABELED, "card", m.start(), m.end(), "confirmed"
        elif _CARD_PREFIX.match(digits):
            if checksum.luhn(digits):
                yield _CHECKED, "card", m.start(), m.end(), "confirmed"
            elif "-" in m[0]:  # space-separated columns of numbers are common in tables
                yield _SHAPED, "card", m.start(), m.end(), "pattern"


def _shaped(text: str, kind: str, shape: re.Pattern[str],
            needs_label: bool = False) -> Iterator[_Candidate]:
    for m in shape.finditer(text):
        if LABELS[kind].search(text, max(0, m.start() - _LABEL_REACH), m.start()):
            yield _LABELED, kind, m.start(), m.end(), "confirmed"
        elif not needs_label:
            yield _SHAPED, kind, m.start(), m.end(), "pattern"


def _account(text: str) -> Iterator[_Candidate]:
    for m in _ACCOUNT_LABELED.finditer(text):
        yield _LABELED, "account", m.start(1), m.end(1), "label"
    for m in _ACCOUNT_BANK.finditer(text):
        yield _NEAR_BANK, "account", m.start(1), m.end(1), "label"


def _candidates(text: str, chosen: frozenset[str]) -> Iterator[_Candidate]:
    # Every kind is looked for even when it was not asked for: a phone number next to a bank
    # name must not come back as an account number because phone was left out.
    for m in _SECRET.finditer(text):
        yield _LABELED, "secret", m.start(), m.end(), "pattern"
    yield from _person_or_company(text, chosen)
    yield from _business(text)
    yield from _card(text)
    yield from _shaped(text, "phone", _PHONE)
    yield from _shaped(text, "email", _EMAIL)
    yield from _shaped(text, "license", _LICENSE)
    yield from _shaped(text, "passport", _PASSPORT, needs_label=True)
    yield from _account(text)


def find(text: str, kinds: Iterable[str] = DEFAULT_KINDS) -> list[Match]:
    """Matches of `kinds` in `text`, in order and without overlaps."""
    chosen = check_kinds(kinds)
    folded, offsets = _fold(text)
    taken = bytearray(len(folded))
    out: list[Match] = []
    # Strongest first; between equals the longer one, then the earlier one.
    for _, kind, start, end, level in sorted(
            _candidates(folded, chosen), key=lambda c: (c[0], c[2] - c[3], c[2])):
        if any(taken[start:end]):
            continue
        taken[start:end] = b"\x01" * (end - start)
        if kind not in chosen:
            continue
        if offsets is not None:
            start, end = offsets[start], offsets[end - 1] + 1
        out.append(Match(kind, start, end, level, text[start:end]))
    return sorted(out, key=lambda m: m.start)
