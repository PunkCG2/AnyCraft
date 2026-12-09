"""Frozen console entry point for jefferson (Windows)."""

import errno
import os
import sys


def _no_mknod(*_args, **_kwargs):
    # jefferson only catches OSError around inode creation; os.mknod does not
    # exist on Windows, so device nodes would abort the whole extraction.
    raise OSError(errno.ENOSYS, "device nodes are not supported on Windows")


if not hasattr(os, "mknod"):
    os.mknod = _no_mknod

if __name__ == "__main__":
    from jefferson.cli import main

    sys.exit(main())
