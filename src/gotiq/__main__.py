"""Allow `python -m gotiq`."""

from gotiq.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
