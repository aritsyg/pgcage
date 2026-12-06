"""`python -m pgcage` is the same program as the `pgcage` console script."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
