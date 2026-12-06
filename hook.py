#!/usr/bin/env python3
"""The hooks' entry point: `python3 -I -S hook.py [hook|nudge]`. Importing cc_guard from here (instead of running it as
a script) lets Python reuse its compiled copy, which is most of what a hook call costs."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cc_guard  # noqa: E402

sys.exit(cc_guard.main(sys.argv[1:] or ["hook"]))
