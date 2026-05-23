"""
pytest conftest. Path setup + dependency stubs.

The backend's services import dockerfile_parse, bashlex, nvdlib, etc.
Those are heavy and not relevant to the unit tests here; stub them with
MagicMock so the test process imports the modules quickly.
"""
import sys
import unittest.mock as _m
from pathlib import Path

# Make `services`, `routers`, `worker` importable as if running from backend/.
BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

# Stub the optional heavy deps we don't exercise in unit tests.
for mod in ("nvdlib",):
    sys.modules.setdefault(mod, _m.MagicMock())
