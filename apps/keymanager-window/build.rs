//! Puts the icon into the program file.

const ICON: &str = "../../packaging/icons/keymanager.ico";

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    println!("cargo::rerun-if-changed={ICON}");
    winresource::WindowsResource::new().set_icon(ICON).compile()
}

#[cfg(not(windows))]
fn main() {
    println!("cargo::rerun-if-changed={ICON}");
}
