//! Keeps this process's standard handles out of the programs it starts (Windows, #207).
//!
//! std starts every child with `bInheritHandles = TRUE` and no handle list, so a child inherits
//! every inheritable handle we hold, whatever its stdio is set to. The standard handles we were
//! given by our caller are usually inheritable (a pipe a script reads us through), so a program we
//! start and leave running kept that pipe open and the caller waited for it to exit. Clearing the
//! inherit flag on our own three standard handles stops that; std still hands a child that should
//! share our output (`Stdio::inherit()`) its own inheritable duplicate.
//!
//! This is the one module in the workspace that may use `unsafe` (see AGENTS.md, Conventions).
#![allow(unsafe_code)]

use std::os::windows::io::AsRawHandle;
use windows::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAGS, SetHandleInformation};

/// Stops programs this process starts from inheriting its standard input, output and error.
/// Call it once, first thing in `main`. A handle that is missing or can't be changed (a console
/// pseudo-handle on old Windows) is left as it is.
pub fn keep_std_handles_out_of_children() {
    let handles = [std::io::stdin().as_raw_handle(), std::io::stdout().as_raw_handle(), std::io::stderr().as_raw_handle()];
    for raw in handles {
        if raw.is_null() {
            continue;
        }
        // SAFETY: SetHandleInformation only reads the handle value and changes that handle's
        // inherit flag in the kernel; it touches no memory of ours. The value is the one std holds
        // for a standard handle, which std never closes. An invalid or stale value makes the call
        // fail with an error (ignored here), it can't make it unsound.
        let _ = unsafe { SetHandleInformation(HANDLE(raw), HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0)) };
    }
}
