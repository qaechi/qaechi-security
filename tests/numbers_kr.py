# SPDX-FileCopyrightText: 2026 Taeyong Kang and qaechi-security contributors
#
# SPDX-License-Identifier: Apache-2.0

"""Made-up numbers for tests. The check digits are worked out here on their own, not with
qaechi.security.checksum, so a mistake there does not hide itself."""

import random


def resident(rng: random.Random, seventh: str, valid: bool = True) -> str:
    first = f"{rng.randrange(100):02}{rng.randint(1, 12):02}{rng.randint(1, 28):02}"
    body = first + seventh + f"{rng.randrange(100000):05}"
    total = sum(int(d) * w for d, w in zip(body, [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5], strict=True))
    last = ((13 if seventh in "5678" else 11) - total % 11) % 10
    return f"{first}-{body[6:]}{last if valid else (last + 1) % 10}"


def business(rng: random.Random, valid: bool = True) -> str:
    body = f"{rng.randint(101, 899)}{rng.randint(1, 99):02}{rng.randrange(10000):04}"
    total = sum(int(d) * w for d, w in zip(body, [1, 3, 7, 1, 3, 7, 1, 3, 5], strict=True))
    last = (10 - (total + int(body[8]) * 5 // 10) % 10) % 10
    last = last if valid else (last + 1) % 10
    return f"{body[:3]}-{body[3:5]}-{body[5:]}{last}"


def corporate(rng: random.Random, office: str = "1313", valid: bool = True) -> str:
    body = f"{office}11{rng.randrange(1000000):06}"
    total = sum(int(d) * (1 + i % 2) for i, d in enumerate(body))
    last = (10 - total % 10) % 10
    return f"{body[:6]}-{body[6:]}{last if valid else (last + 1) % 10}"


def card(rng: random.Random, valid: bool = True) -> str:
    body = "4" + "".join(str(rng.randrange(10)) for _ in range(14))
    total = 0
    for i, d in enumerate(body):
        n = int(d) * (2 if i % 2 == 0 else 1)
        total += n // 10 + n % 10
    last = (10 - total % 10) % 10
    digits = body + str(last if valid else (last + 1) % 10)
    return "-".join(digits[i:i + 4] for i in range(0, 16, 4))
