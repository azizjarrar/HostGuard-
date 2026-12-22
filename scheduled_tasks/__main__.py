"""Allow running the standalone scheduled-tasks scanner cleanly via `python -m scheduled_tasks`."""

from scheduled_tasks.scanner import main

if __name__ == "__main__":
    main()
