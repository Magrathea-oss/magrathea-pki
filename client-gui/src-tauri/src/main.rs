// Magrathea PKI Trust Engine — Client GUI entry point.
//
// Delegates to lib::run() for Tauri lifecycle.  This file exists to
// satisfy the Cargo bin entry point.

fn main() {
    magrathea_client_gui_lib::run();
}
