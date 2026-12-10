# Engine installs: Java comes with the engines that run on it, Install off when there is nothing to do

What changed: installing JADX, Apktool or Vineflower (by id or in a profile) also installs the Java runtime when no Java is set or found, and the MCP question names it; Settings → Engines says so on those engines. Install is off, with "Everything selected is already installed.", when every engine picked is already there. When an install starts from further down the page, the progress scrolls into view.
Why: found by end-to-end tests of the portable build.
How to change it back: nothing to change; set a Java in Settings to use your own.
