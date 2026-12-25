//! PolyVerso window app: the same clean HTML interface as before (ui.html),
//! shown in a native WebView2 window; the recording engine underneath is the
//! same one the console app uses.
//!
//! Design note (kept from the Python build): every call the page makes
//! returns immediately. Long work (scanning, pairing, recording) runs on
//! background threads and leaves updates in buffers that the page pulls
//! ~7 times a second via `poll()`, so the window never freezes.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[cfg(windows)]
mod gui;

fn main() {
    polyverso::log::install_panic_hook();
    #[cfg(windows)]
    gui::run();

    #[cfg(not(windows))]
    {
        eprintln!(
            "The PolyVerso window app is Windows-only (it uses WebView2).\n\
             Use the console version instead:  polyverso-cli"
        );
        std::process::exit(1);
    }
}
