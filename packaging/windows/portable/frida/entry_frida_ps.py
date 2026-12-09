# Entry point for frida-ps (frida-tools: frida_tools.ps:main), frozen by frida.spec.
import sys

from frida_tools.ps import main

if __name__ == "__main__":
    sys.exit(main())
