"""Allow running hmacprobe via `python -m hmacprobe`."""

import sys

from hmacprobe.cli import main

if __name__ == "__main__":
    sys.exit(main())
