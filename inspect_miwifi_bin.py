#!/usr/bin/env python3
"""Read-only Xiaomi MiWiFi firmware BIN and UBI metadata inspector."""

import sys

from miwifi_inspector import *  # noqa: F401,F403 - preserve the former script API
from miwifi_inspector.cli import main


if __name__ == "__main__":
    sys.exit(main())
