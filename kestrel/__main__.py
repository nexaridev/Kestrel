import sys
from .command_names import CLI_COMMANDS

if len(sys.argv) > 1 and sys.argv[1] in CLI_COMMANDS:
    from .cli import main
else:
    from .app import main

raise SystemExit(main())
