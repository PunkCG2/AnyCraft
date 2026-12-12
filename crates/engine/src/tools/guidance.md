<!--
Built-in analysis guidance, compiled into the engine (crates/engine/src/tools/guidance_tools.rs).
Written for Craft Anything in its own words; it describes Craft's tools only.

Format:
  ## workflow: <id>        starts a workflow (id: lower-case letters, digits, '-')
  title: / tags: / when:   one-line fields right after the heading
  ### <heading>            starts a section (sections are numbered from 1 within the workflow)
Tool ids in `backticks` are checked against the registry by a test, so a renamed tool fails the build.
Edit freely: nothing else depends on the order or the count.
-->

## workflow: first-look
title: Look at something you know nothing about
tags: start triage unknown file first open identify
when: You have a file or folder and no idea what it is.

### Open it and let Craft say what it is
Call `core_target_open` with the absolute path, then `core_target_triage`. Triage names the kind (program, app package, archive, capture, database...) and lists the next tools to try, so follow its list before choosing anything yourself.

### Read the overview
`core_overview_show` gives sizes, hashes and headline facts. Note the sha256: every record you make later is tied to it.

### Check what is inside a container
For a folder, ZIP or installer use `core_archive_show`; for an unrecognised blob try `core_packed_files_list` and `formats_entropy_runs_list` (high entropy usually means compressed or encrypted data).

### Write down what you do not know
Record each open question with `core_unknown_add` while it is fresh. Close it later with `core_unknown_edit` and `core_unknown_verify` once evidence backs the answer.

## workflow: windows-program
title: Triage a Windows program (EXE or DLL)
tags: windows pe exe dll native program imports resources signature
when: The target is a Portable Executable.

### Identify and layout
`core_target_open`, `core_target_triage`, then `native_layout_show` for sections, headers and whether the file is stripped or packed. A section with very high entropy (see `formats_entropy_runs_list`) suggests a packer; unpack before reading code.

### What it talks to
`native_library_calls_list` shows the imported libraries and functions; they tell you quickly whether the program uses networking, crypto, the registry or the file system. `native_offered_symbols_list` shows what it exports.

### Who made it and what is embedded
`native_publisher_show` reads the signature block and publisher. `native_pe_resources_list` lists icons, version info, manifests and embedded files. `native_loadconfig_show` shows the load configuration (security cookie, control-flow guard data). `native_pe_overlay_show` finds data appended after the program (installer payloads, signature tables). `native_unwind_ranges_list` reads the x64 function table (.pdata) for function boundaries in a stripped file.

### Data structures
`native_c_types_define` stores C struct, union, enum and typedef declarations with the program; `native_data_show` with a type then lays one out at an address and reads its fields, and `native_c_types_list` lists what is stored.

### Strings, then functions
`native_strings_find` (or `native_strings_browse`) for URLs, paths and messages. Then `native_functions_search` for a name and `native_function_study` for a one-call dossier on a function: signature, callers, callees, strings it touches and pseudo-code.

### Follow a behaviour through the code
`core_feature_find` looks for a behaviour by words; `native_call_path_find` gives the call chain between two functions; `native_xrefs_list` answers who uses an address. Rename and comment what you learn with `native_function_label` and `native_comment_write` so the next reader benefits.

### Optional: watch it run
`runtime_walkthrough_record` runs a program under capture and records its window, files and exit. It executes the program, so it needs consent; do it in a disposable machine.

## workflow: linux-program
title: Triage a Linux or Unix program (ELF)
tags: linux elf unix shared library kernel module
when: The target is an ELF executable, shared object or kernel module.

### Identify
`core_target_open`, `core_target_triage`, `native_layout_show`.

### Dependencies and build facts
`native_elf_dependencies_show` lists needed libraries, SONAME and search paths. `native_elf_notes_list` reads build-id and ABI notes. `native_debug_link_show` tells where separate debug files would be found. `native_dwarf_units_list` lists compile units when debug data exists. `native_dwarf_types_list` and `native_dwarf_type_show` recover struct, enum and array layouts and global variable types from DWARF (including type units) or from a Microsoft PDB file (pass the .pdb path; a PE file only says where its PDB is), and `native_dwarf_types_list` with kind local lists function locals and parameters.

### Entry points that run early
`native_initializers_list` lists constructors and destructors; `native_unwind_ranges_list` recovers function boundaries from exception tables in stripped files.

### Language specific shortcuts
Rust: `native_rust_binary_show`. Go: `native_go_binary_show`. Kernel module: `native_kernel_module_show`; a whole kernel image: `native_kernel_config_show`.

### Code
`native_functions_search`, `native_function_study`, `native_function_pseudocode`, `native_call_graph_show`.

## workflow: macos-ios-app
title: Triage a Mac or iPhone app
tags: apple macho ios macos ipa app bundle swift objective-c
when: The target is a Mach-O file or an app bundle.

### Identify slices and signing
`apple_slices_list` for universal binaries, `apple_macho_show` for headers and load commands, `apple_signature_show` for the code signature and entitlements.

### Declared configuration
`apple_plist_show` reads Info.plist and other property lists; `apple_assets_list` reads asset catalogs; `apple_nib_decode` decodes interface files.

### Types and dispatch
`apple_objc_classes_list`, `apple_objc_protocols_list`, `apple_swift_types_list`; `apple_swift_symbols_demangle` for readable Swift names; `apple_dispatch_show` for message dispatch metadata.

### Libraries and a feature trace
`native_macho_function_starts_list` lists the linker's function starts and the data embedded in code. `apple_dylibs_resolve` shows how each library name is found at load time. `apple_ui_action_trace` follows a control to its handler. `apple_app_graph_build` makes a graph you can compare across versions.

## workflow: android-app
title: Triage an Android app (APK)
tags: android apk dex manifest permissions jni flutter
when: The target is an APK, a DEX file or an unpacked Android app.

### Package facts
`android_package_show` gives package name, version, permissions, signing and the debuggable flag. `android_components_list` lists activities, services, receivers and providers (the entry points other apps can reach).

### Resources and strings
`android_resources_read` decodes the compiled resources and the manifest.

### Code
`android_classes_find` to search by name, `android_class_show` and `android_method_show` to read one, `android_class_users_find` to see who calls it.

### Native parts and frameworks
`android_jni_bindings_list` links Java methods to native functions. For a Flutter app use `android_flutter_identify` then `android_dart_snapshot_show`. Native libraries inside the APK can be opened as their own targets with `core_archive_extract` followed by `core_target_open`.

### Behaviour on a phone
With a connected device, `adb_apps_find`, `adb_app_show`, `adb_log_read` and `adb_screenshot_take` observe the installed app. Installing or launching changes the device and needs consent.

### Rebuild map
`android_app_graph_build` produces a graph of components and calls for later comparison.

## workflow: firmware-image
title: Triage a firmware image
tags: firmware flash image router iot embedded carve filesystem
when: The target is a raw flash dump, a vendor update file or a microcontroller image.

### Find the regions
`firmware_regions_list` scans for known signatures (file systems, compressed streams, headers) and gives offsets. `formats_entropy_runs_list` shows which stretches are compressed or encrypted.

### Carve and unpack
`firmware_image_extract` writes the regions out to a folder you choose. Open interesting extracted files as new targets.

### Boot data
`firmware_devicetree_show` reads a device tree (which chips and buses the board has). For a raw code image with no header, reopen with `core_target_open` using format raw-binary, an architecture and an entry point.

### Vector table
`native_firmware_vectors_show` reads a microcontroller image's interrupt table (ARM-M or RISC-V): stack pointer, handlers, Thumb-bit mistakes and shared default handlers; pass a CMSIS-SVD description to name the interrupts.

### Code
Once a region is a program, continue with `native_functions_list`, `native_strings_browse` and `native_function_study`.

### Limits worth stating
Encrypted regions stay opaque; say so in an unknown (`core_unknown_add`) instead of guessing.

## workflow: bios-uefi
title: Triage a BIOS or UEFI image
tags: bios uefi firmware flash volume nvram variables
when: The target is a motherboard flash image or a UEFI capsule.

### Map the volumes
`firmware_uefi_tree_show` lists firmware volumes and the files in them with their types.

### Pull modules out
`firmware_uefi_files_extract` writes selected modules; open them with `core_target_open` to read the PE code inside.

### Stored settings
`firmware_uefi_variables_list` reads variable storage regions (boot order, security flags). A missing region is "not present in this image", not proof the board has none.

### Look for the usual points of interest
Read strings of extracted modules with `native_strings_find`; check signatures with `native_publisher_show`.

## workflow: electron-app
title: Triage an Electron or JavaScript desktop app
tags: electron asar javascript node chromium bundle fuses source
when: The target is a folder or executable of an Electron app, or an ASAR archive.

### Understand the package
`app_folder_explain` says what an installed folder is built on. For a packed app, `core_archive_show` lists the ASAR; `core_archive_extract` writes it out.

### Hardening switches
`js_electron_fuses_show` reads the fuse settings of the executable (is the integrity check on, may Node run in the page, is the debug flag honoured).

### The code
`js_app_map` builds a map of modules, exports and network or file uses. `js_source_locate` finds original sources from source maps; `js_sources_restore` writes them out. `js_function_explain` explains one function.

### Running app
`js_electron_pages_list`, `js_electron_page_show` and `js_runtimes_list` inspect a running app that exposes a debugging port. Starting the app executes it.

### Compare versions
`app_graphs_compare` and `js_exports_compare` show what changed between two builds.

## workflow: dotnet-app
title: Triage a .NET app
tags: dotnet csharp managed assembly il decompile nuget
when: The target is a .NET assembly (PE with a managed header).

### Assembly facts
`managed_assembly_show` gives references, target framework, entry point and metadata tables.

### Members
`managed_members_list` lists types, methods and fields. For readable code use `managed_ilspy_decompile` when the optional decompiler is installed; without it the built-in views of members and IL still work.

### Native boundaries
`managed_native_calls_list` lists calls out to native code; `managed_native_calls_verify` checks them against the native library.

### Packaging and versions
`formats_nuget_package_show` reads a NuGet package. `managed_assemblies_compare` shows differences between two builds.

## workflow: java-program
title: Triage a Java program
tags: java jar class bytecode war decompile
when: The target is a JAR, WAR or class file.

### List and read
`java_archive_show` lists classes and the manifest; `java_classes_find` searches; `java_class_show` and `java_method_show` read the constant pool and bytecode.

### Callers
`java_class_users_find` finds who references a class.

### Source-like view
`java_vineflower_decompile` produces Java source when the optional decompiler is installed.

### Build metadata
`formats_maven_metadata_show` reads Maven or Gradle metadata inside the package.

## workflow: website
title: Study a website
tags: web site page browser javascript api network har openapi
when: You have a URL, not a file.

### Look as a visitor
`web_site_open`, `web_site_capture` and `web_page_states_capture` record pages as a visitor sees them. These work in Clean room because they only observe from outside.

### Page internals (Deep mode)
`web_page_show` lists a page's resources; `web_page_js_analyze` studies its scripts; `web_scripts_save` stores them; `web_listeners_list` lists event handlers; `web_modules_trace` follows module imports.

### Network behaviour
`web_recording_show` reads a saved recording (HAR); `web_openapi_export` turns observed calls into an API description. `js_app_map` gives the static side of the same app for comparison.

### Compare
`web_snapshots_compare` and `web_pixels_compare` compare two captures or screenshots.

### Close
`web_site_close` when done, so the browser this session started does not linger.

## workflow: windows-driver
title: Triage a Windows driver
tags: windows driver sys kernel pe ioctl signature
when: The target is a .sys file or a kernel-mode PE.

### Basics
`core_target_open`, `native_layout_show`, `native_publisher_show` (is it signed and by whom). Craft only reads the file; it never loads the driver.

### Imports tell the story
`native_library_calls_list`: kernel imports (device creation, IRP handling, memory mapping, registry callbacks) show what the driver can do.

### The entry point and dispatch
`native_functions_list` then `native_function_study` on the entry point. Dispatch routines are usually assigned to an array of function pointers; `native_xrefs_list` on those assignments finds them.

### Strings and resources
`native_strings_find` for device names and registry paths; `native_pe_resources_list` for version information.

### Write limits down
Record anything that needs a running kernel debugger as an unknown (`core_unknown_add`); Craft does not drive kernel debuggers.

## workflow: network-capture
title: Study a packet capture
tags: network pcap pcapng packets protocol dns tls traffic
when: The target is a saved capture.

### Inventory
`packets_capture_show` gives the capture summary; `packets_inventory_show` groups conversations, hosts and protocols.

### Fields
`packets_fields_show` decodes headers of selected packets with the built-in decoder. `engines_tshark_check` says whether the optional external analyser is present.

### Tie it to code
If you also have the program, compare its endpoints with observed ones using `app_runtime_correlate`.

### Honest limits
Encrypted payloads stay encrypted; say what could not be read in an unknown.

## workflow: radio-recording
title: Decode a recorded radio signal
tags: radio signal sdr recording decode
when: The target is a saved baseband recording.

### Pick a decoder
`radio_decoders_list` lists what is built in; `radio_recording_decode` decodes with one you name. Parameters (sample rate, centre frequency) must come from you; Craft does not guess them.

## workflow: game-files
title: Look inside a game's data
tags: game unity unreal pak archive texture sound il2cpp
when: The target is a game folder or one of its package files.

### Packages
`game_archives_list` finds the packages; `game_pak_list`, `game_iostore_list`, `game_unity_list` and `game_unity_bundle_list` list contents by engine.

### Export
`game_pak_extract`, `game_unity_asset_export`, `game_unreal_texture_export` and `game_unreal_sound_export` write assets out.

### Code names
`game_unity_code_names_show` recovers type and method names from Unity metadata. It also reads a Unity WebGL build (its Build folder or `*.data` file; `game_unity_web_data_list` lists what the data file holds) and links the metadata to the build's WebAssembly program.

## workflow: database-file
title: Read a database file
tags: sqlite database db tables schema
when: The target is a SQLite file.

### Schema and rows
`db_sqlite_show` opens the file read-only and lists schema and a bounded number of rows. It never writes.

## workflow: wasm-module
title: Read a WebAssembly module
tags: wasm webassembly module exports imports
when: The target is a .wasm file.

### Interface
`formats_wasm_module_show` lists imports, exports and sections. `formats_wasm_compare` shows interface differences between two modules.

## workflow: rebuild-an-app
title: Rebuild an app from what you learned
tags: rebuild reconstruct clone rewrite compare coverage ledger
when: You studied something and now want to build your own version.

### Collect evidence first
Finish the studies for the target kind (see the other workflows), saving findings with `core_finding_record` and open points with `core_unknown_add`.

### Brief and plan
`core_brief_write` states what to build and what must match. `core_plan_update` keeps the steps. `core_investigation_show` gives the whole state at any time.

### Obligations and coverage
`app_ledger_build` turns the evidence into a ledger of things the rebuild owes; `app_coverage_evaluate` measures how much of it the new code covers; `app_rebuild_claim_check` tests a claim such as "this function is equivalent".

### Compare to the original
`app_graphs_compare` and `app_function_versions_compare` compare structure; `runtime_captures_compare` compares recorded runs of the original and the rebuild.

### Hand over
`core_handoff_write` leaves notes for the next session; `core_report_write` or `core_report_save` produces a readable report.

## workflow: evidence-hygiene
title: Keep your evidence honest
tags: evidence unknown finding export import bundle report reset
when: You want results another person can check.

### One claim, one record
Every tool result is an evidence record with an id. Cite ids in findings (`core_finding_record`). `core_evidence_links_show` shows what a record was derived from.

### Say what you could not see
Missing data is "not found in what was read", not "does not exist". Record the gap with `core_unknown_add`; settle it with `core_unknown_edit` and check with `core_unknown_verify`.

### Share
`core_evidence_export` writes a bundle; `core_evidence_import` loads one and rejects tampered records; `core_evidence_exports_compare` shows what changed between two bundles.

### Start over
`core_investigation_reset` closes the targets and, only if you ask, clears the session's evidence after saving a bundle first.

## workflow: choosing-tools
title: Find out which tools fit a target
tags: tools available unavailable engine deep clean room capabilities
when: A tool refuses, or you do not know where to start.

### Ask Craft
`core_tools_availability_show` lists, for the active target, which tools apply and which do not, with the reason (needs Deep mode, an engine is missing, another operating system, wrong kind of target).

### Fix the reason
Engines: `engines_list` and `engines_install`. Modes: `settings_set` with deep_mode. Limits that cut a result short: `settings_limits_show` and `settings_limits_set`.
