# Entry point for frida-trace (frida-tools: frida_tools.tracer:main), frozen by frida.spec.
import sys

from frida_tools.tracer import main

if __name__ == "__main__":
    sys.exit(main())
