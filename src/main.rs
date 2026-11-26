#[cfg(target_os = "linux")]
mod cli;
#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    match cli::run() {
        Ok(status) => status,
        Err(error) => {
            eprintln!("capri: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("capri: the Ethernet prototype requires Linux");
    std::process::ExitCode::FAILURE
}
