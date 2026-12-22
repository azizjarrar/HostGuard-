"""Allow running the standalone services scanner cleanly via `python -m services`."""

from services.scanner import main

if __name__ == "__main__":
    main()
