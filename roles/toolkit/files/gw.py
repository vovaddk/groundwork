#!/usr/bin/python3 -I
"""Entry point of the groundwork server tools."""

import sys

sys.path.insert(0, "/usr/local/lib/groundwork")

from gw.cli import main

sys.exit(main())
