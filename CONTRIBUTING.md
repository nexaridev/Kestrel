# Contributing to Kestrel

Use Python 3.12 for development and install the project with `python -m pip install -e ".[build]"`. Run `python -m unittest discover -s tests -q` and `python -m kestrel selftest` before submitting a change.

Use small harmless fixtures for parser or decompiler regressions. Check extraction, readable recovery and fallback status independently. Preserve the input file during inspection and include explicit diagnostics for unsupported formats or bytecode.

Keep pull requests focused on a reproducible problem or a documented inspection workflow. Include the verification performed and any remaining compatibility limits. External backends are optional and should fail with an actionable message.

Source is currently supplied without an open-source license grant. Distribution terms are pending the project owner’s choice.
