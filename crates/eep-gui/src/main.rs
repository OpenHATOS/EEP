//! Binary entry point for `eep-gui`.

use eep_core::DEFAULT_LOCAL_SOCKET_PATH;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().any(|arg| arg == "--notifier") {
        let socket_path = std::env::var("EEP_SOCKET_PATH")
            .unwrap_or_else(|_| DEFAULT_LOCAL_SOCKET_PATH.to_owned());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(eep_gui::run_notifier(socket_path))
            .map_err(std::io::Error::other)?;
        return Ok(());
    }

    eep_gui::run()?;
    Ok(())
}
