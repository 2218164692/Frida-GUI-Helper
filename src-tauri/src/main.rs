// Release builds must not spawn an extra console window on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    frida_gui_helper_lib::run()
}
