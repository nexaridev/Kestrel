import sys

if len(sys.argv) > 1 and sys.argv[1] in {"selftest", "doctor", "inspect", "graph", "hex", "formats", "check-source", "decompile", "decompile-managed", "--help", "-h"}:
    from .cli import main
else:
    from .app import main

raise SystemExit(main())
