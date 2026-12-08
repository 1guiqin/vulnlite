"""PyInstaller hook for dirsearch's package-local `lib.*` imports.

dirsearch inserts its own directory into sys.path and imports modules as
top-level `lib.*`. PyInstaller needs those modules collected explicitly.
"""

from __future__ import annotations

import os
import sys

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

hiddenimports = []
datas = []

try:
    import dirsearch

    base = os.path.dirname(os.path.abspath(dirsearch.__file__))
    if base not in sys.path:
        sys.path.insert(0, base)
    hiddenimports += collect_submodules("dirsearch")
    hiddenimports += collect_submodules("lib")
    datas += collect_data_files("dirsearch")
except Exception:
    # A missing optional install must not break a source-only dev build; the
    # application itself reports the missing dirsearch dependency at runtime.
    pass
