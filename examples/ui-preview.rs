use std::time::Duration;

use autocert::http;
use autocert::issue::{App, Settings};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() {
    autocert::install_crypto_provider();
    let dir = tempfile::tempdir().expect("temp dir");
    let app = App::new(
        Settings {
            state_dir: dir.path().into(),
            renew_before_ms: 30 * 24 * 60 * 60 * 1000,
            retry_base_ms: 15_000,
            nginx_public_port: 9443,
        },
        "desk-key".into(),
    );
    let listener = TcpListener::bind("127.0.0.1:8765").await.expect("bind");
    eprintln!("preview http://127.0.0.1:8765");
    let cancel = CancellationToken::new();
    tokio::spawn(async move {
        tokio::signal::ctrl_c().await.ok();
        cancel.cancel();
    });
    let _ = Duration::from_secs(1);
    http::serve(listener, app, CancellationToken::new())
        .await
        .expect("serve");
}
