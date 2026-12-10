# Engine installs: Android profile brings Java, cancel says cancel, Retry keeps the rest

What changed: the `android` profile now installs the Java runtime JADX, Apktool and Vineflower run on, so they work on a computer without Java. A cancelled install is reported as a cancel (in the app, the CLI result and MCP), not as engines that failed. In the app, Retry on one engine keeps the other engines that didn't install in the results, and the message of the install before is taken down. The MCP question no longer asks when everything named is already installed, and for Unity or Unreal it says the vendor's installer is downloaded and opened. unblob's own `bin` and `licenses` folders are replaced in place again, not kept aside. The "all" profile's summary is translated in the Spanish overlay.
Why: found by end-to-end tests of the portable build in the app, the CLI and over MCP.
How to change it back: nothing to change; untick Java in Settings → Engines if it is not wanted.
