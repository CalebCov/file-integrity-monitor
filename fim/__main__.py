"""Lets you run the tool as: python -m fim <command>"""

import sys

from fim.cli import main

if __name__ == "__main__":
    sys.exit(main())
