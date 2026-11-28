"""Allow executing Khopesh via `python -m khopesh`."""

from khopesh.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
