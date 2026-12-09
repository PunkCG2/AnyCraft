import multiprocessing
import sys

if __name__ == "__main__":
    # Required for spawned pool workers in a frozen exe; must run first.
    multiprocessing.freeze_support()
    from unblob.cli import main

    sys.exit(main())
