# SPDX-FileCopyrightText: 2026 Taeyong Kang and qaechi-security contributors
#
# SPDX-License-Identifier: Apache-2.0

"""Check digits and birth dates. Every function takes digits only.

A correct check digit is evidence. A wrong one is not proof of the opposite: resident and
foreigner numbers issued since October 2020 have no check digit, and neither do corporate
registration numbers under the current rule (office, type, seven-digit serial).
"""

from __future__ import annotations

import datetime

_CENTURY = {"9": 1800, "0": 1800, "1": 1900, "2": 1900, "5": 1900, "6": 1900,
            "3": 2000, "4": 2000, "7": 2000, "8": 2000}


def _weighted(digits: str, weights: tuple[int, ...]) -> int:
    return sum(int(d) * w for d, w in zip(digits, weights, strict=False))


def birth_date(digits: str) -> bool:
    """Do the first seven digits (YYMMDD and the century digit) name a real day?"""
    try:
        datetime.date(_CENTURY[digits[6]] + int(digits[:2]), int(digits[2:4]), int(digits[4:6]))
    except ValueError:
        return False
    return True


def resident(digits: str) -> bool:
    """Resident (seventh digit 0-4, 9) or foreigner (5-8) registration number."""
    rest = _weighted(digits, (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)) % 11
    base = 13 if digits[6] in "5678" else 11
    return (base - rest) % 10 == int(digits[12])


def business(digits: str) -> bool:
    total = _weighted(digits, (1, 3, 7, 1, 3, 7, 1, 3, 5)) + int(digits[8]) * 5 // 10
    return -total % 10 == int(digits[9])


def corporate(digits: str) -> bool:
    return -_weighted(digits, (1, 2) * 6) % 10 == int(digits[12])


def luhn(digits: str) -> bool:
    total = 0
    for i, d in enumerate(reversed(digits)):
        n = int(d) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0
