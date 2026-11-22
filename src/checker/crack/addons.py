"""Back-compat shim: the add-on registry now lives in checker.addons.

Kept so existing imports (crack back-ends, tests) keep working while the registry
covers every optional tool, not just cracking.
"""

from __future__ import annotations

from checker.addons import Addon, addons, available_keys, is_available

__all__ = ["Addon", "addons", "available_keys", "is_available"]
