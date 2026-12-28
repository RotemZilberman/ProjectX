"""Isolated-mode entrypoint for ProjectX."""
from pathlib import Path
import sys

if sys.version_info < (3, 10):
    sys.exit("ProjectX needs Python 3.10+")
sys.path.insert(0, str(Path(__file__).resolve().parent))
from px_training.cli import main

if __name__ == "__main__":
    sys.exit(main())
