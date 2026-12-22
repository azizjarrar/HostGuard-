"""Allow running the standalone system-resources monitor cleanly via `python -m system_resources`."""

from system_resources.scanner import main

if __name__ == "__main__":
    main()
