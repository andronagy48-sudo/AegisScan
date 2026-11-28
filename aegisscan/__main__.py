"""Allow executing AegisScan via `python -m aegisscan`."""

from aegisscan.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
