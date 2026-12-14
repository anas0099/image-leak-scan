"""Allow ``python -m image_leak_scan``."""

import sys

from image_leak_scan.cli import main

sys.exit(main())
