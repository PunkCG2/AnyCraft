# Engines install by profile, and adb asks for Google's terms first

What changed: `engines_install` (and `craft-anything-cli engines install`) now installs a profile (essential, deep, android, firmware, network, debug, all), several engines or everything, with progress, resumable checked downloads and a result for each engine. tshark, YARA, rtl_433, mitmdump, GDB, objdump, unblob's extractors and ilspycmd can be installed on Windows from the app's own installer, not only by the portable package's script. adb is only downloaded after you accept Google's Android SDK terms (https://developer.android.com/studio/terms): a call without `accept_terms`, or without a yes at the terminal, refuses and downloads nothing.
Why: one installer for the first-run screen, the command line and agents, and no download under terms nobody read.
How to change it back: nothing to change; accept the terms (`--accept-terms`, or answer yes) to install adb as before.
