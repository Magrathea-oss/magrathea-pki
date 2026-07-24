// Magrathea PKI Trust Engine — Desktop GUI entry point.
//
// Delegates to lib::run() for Tauri lifecycle.  This file exists to
// satisfy the Cargo bin entry point.

fn main() {
    magrathea_desktop_gui_lib::run();
}
