"""Frozen console entry point for ubireader_extract_files."""
import sys

if __name__ == "__main__":
    from ubireader.scripts.ubireader_extract_files import main

    sys.exit(main())
