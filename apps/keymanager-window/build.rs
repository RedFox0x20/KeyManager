//! Puts the icon into the program file.

fn main() -> std::io::Result<()> {
    println!("cargo::rerun-if-changed=../../packaging/icons/keymanager.ico");
    #[cfg(windows)]
    winresource::WindowsResource::new()
        .set_icon("../../packaging/icons/keymanager.ico")
        .compile()?;
    Ok(())
}
