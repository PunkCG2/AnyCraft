# Entry point for frida-ls-devices (frida-tools: frida_tools.lsd:main), frozen by frida.spec.
import sys

from frida_tools.lsd import main

if __name__ == "__main__":
    sys.exit(main())
