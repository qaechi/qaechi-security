# SPDX-FileCopyrightText: 2026 Taeyong Kang and qaechi-security contributors
#
# SPDX-License-Identifier: Apache-2.0

"""qaechi-security: find ID numbers and secrets in document text, and keep them out of
places that do not need them.

    from qaechi.security import Pseudonymizer, find, mask

Pure Python, no dependencies, no network calls.
"""

from .detect import DEFAULT_KINDS, KINDS, Match, find
from .mask import mask
from .pseudonym import Pseudonymizer

__version__ = "0.1.0"  # x-release-please-version

__all__ = ["DEFAULT_KINDS", "KINDS", "Match", "Pseudonymizer", "find", "mask"]
