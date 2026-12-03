use email_forensics_server::{application_with_editor, bind_loopback};
use std::{env, io, path::PathBuf};
use uuid::Uuid;

#[tokio::main]
async fn main() -> io::Result<()> {
    let dev = env::var("EMAIL_FORENSICS_DEV").as_deref() == Ok("1");
    let port = env::var("EMAIL_FORENSICS_PORT")
        .unwrap_or_else(|_| "4317".into())
        .parse::<u16>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid port"))?;
    let socket = bind_loopback(port).await?;
    let address = socket.local_addr()?;
    let assets = env::var_os("EMAIL_FORENSICS_UI")
        .map(PathBuf::from)
        .unwrap_or(env::current_exe()?.with_file_name("ui"));
    let key = Uuid::new_v4().simple().to_string();
    let editor_token = env::var("EMAIL_FORENSICS_EDITOR_TOKEN").ok();
    let app = application_with_editor(
        address,
        key.clone(),
        if dev && !assets.exists() {
            None
        } else {
            Some(&assets)
        },
        dev,
        editor_token,
    )?;
    let origin = if dev {
        env::var("EMAIL_FORENSICS_DEV_ORIGIN")
            .unwrap_or_else(|_| "http://127.0.0.1:4200".to_owned())
    } else {
        format!("http://{address}")
    };
    println!("Private investigation link: {origin}/#access={key}");
    axum::serve(socket, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
}

async fn shutdown_signal() {
    if env::var("EMAIL_FORENSICS_STOP_ON_STDIN_EOF").as_deref() == Ok("1") {
        tokio::select! {
            _ = wait_for_parent_pipe_close() => {},
            _ = operating_system_shutdown_signal() => {},
        }
    } else {
        operating_system_shutdown_signal().await;
    }
}

async fn wait_for_parent_pipe_close() {
    use tokio::io::AsyncReadExt;
    let mut stdin = tokio::io::stdin();
    let mut byte = [0u8; 1];
    loop {
        match stdin.read(&mut byte).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

async fn operating_system_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
