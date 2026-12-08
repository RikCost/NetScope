"""Interface language: Russian (source text) or English.

The language is chosen once at start-up, before the other modules are imported:
NETSCOPE_LANG environment variable, then the "language" key in settings.json,
then the Windows display language. Changing it requires a restart.
"""

import ctypes
import json
import os
from pathlib import Path

LANGUAGES = {"ru": "Русский", "en": "English"}
SETTINGS_PATH = Path(os.environ.get("APPDATA") or Path.home()) / "NetScope" / "settings.json"


def system_language():
    try:
        language = ctypes.windll.kernel32.GetUserDefaultUILanguage()
    except (AttributeError, OSError):
        return "en"
    return "ru" if language & 0x3FF == 0x19 else "en"


def saved_language(path=SETTINGS_PATH):
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8")).get("language")
    except (OSError, ValueError, AttributeError):
        return None
    return value if value in LANGUAGES else None


def detect_language():
    value = os.environ.get("NETSCOPE_LANG", "").strip().lower()
    if value in LANGUAGES:
        return value
    return saved_language() or system_language()


LANG = detect_language()
_catalog = None


def catalog():
    global _catalog
    if _catalog is None:
        from locale_en import EN
        _catalog = EN
    return _catalog


def tr(text, *args, **kwargs):
    """Translate Russian source text and fill {placeholders} like str.format."""
    return tr_in(LANG, text, *args, **kwargs)


def tr_in(language, text, *args, **kwargs):
    """Translate into a given language, e.g. to ask about switching to it."""
    if language == "en":
        text = catalog().get(text, text)
    return text.format(*args, **kwargs) if args or kwargs else text
