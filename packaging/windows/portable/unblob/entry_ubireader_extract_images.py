"""Frozen console entry point for ubireader_extract_images."""
import sys

if __name__ == "__main__":
    from ubireader.scripts.ubireader_extract_images import main

    sys.exit(main())
