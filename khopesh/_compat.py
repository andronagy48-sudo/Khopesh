"""Compatibility shims so Khopesh runs unchanged on Python 3.10 through 3.13.

Python 3.11 added ``enum.StrEnum`` and ``datetime.UTC``. Both are used throughout
Khopesh, so 3.10 users would hit an ImportError on a plain install. This module
keeps a single place for those two shims instead of scattering version checks.
"""

from __future__ import annotations

import enum
import sys
from datetime import datetime, timezone

# ``datetime.UTC`` is an alias for ``timezone.utc``; the alias itself exists from 3.11.
UTC = timezone.utc

if sys.version_info >= (3, 11):  # pragma: no cover - taken on Python 3.11+
    from enum import StrEnum
else:  # pragma: no cover - taken on Python 3.10
    class StrEnum(str, enum.Enum):  # noqa: UP042
        """Backport of ``enum.StrEnum`` (Python 3.11+)."""

        def __str__(self) -> str:
            return str(self.value)


__all__ = ["UTC", "StrEnum", "datetime", "timezone"]
