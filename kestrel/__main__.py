import sys

if len(sys.argv) > 1:
    from .cli import main
else:
    from .app import main

raise SystemExit(main())
