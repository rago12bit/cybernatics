"""Sekurova's core package. The product was called Bulwark until 3.2.0, and settings started with
`BULWARK_`. An install that still sets the old names keeps working: each is read under its new name
unless the new one is set too. This file is copied alone into small images, so it imports nothing
from the package."""

import os

for _key, _value in list(os.environ.items()):
    if _key.startswith("BULWARK_"):
        os.environ.setdefault("SEKUROVA_" + _key[len("BULWARK_") :], _value)
