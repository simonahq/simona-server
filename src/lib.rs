pub mod audit;
pub mod auth;
pub mod catalog;
pub mod cli;
pub mod http;
pub mod portal;
pub mod push;
pub mod service;
pub mod store;
pub mod workspace;

pub async fn start() -> std::io::Result<()> {
    cli::run().await
}
