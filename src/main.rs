#[tokio::main]
async fn main() -> std::process::ExitCode {
    match simona_server::start().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
