use anyhow::Context;
use rmcp::{
    service::{QuitReason, ServerInitializeError},
    transport::stdio,
    ServiceExt,
};
use std::time::Duration;
use umbra::server::DebugMcpServer;

fn main() -> anyhow::Result<()> {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("setup")) {
        return Ok(umbra_setup::run()?);
    }
    serve()
}

#[tokio::main]
async fn serve() -> anyhow::Result<()> {
    unsafe {
        use windows::Win32::System::Diagnostics::Debug::{
            SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX,
        };
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    }
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();

    let server = DebugMcpServer::new();
    let mut interrupted = false;
    let result = run_stdio(server.clone(), &mut interrupted).await;

    tracing::info!("Detaching sessions and closing traces");
    if let Err(error) = server.session_manager.destroy_all().await {
        tracing::error!("Error during shutdown: {error}");
    }
    server.ttd_manager.close_all().await;
    if let Err(error) = server.static_manager.close_all().await {
        tracing::error!("Error closing static sessions: {error}");
    }
    server.frida_manager.close_all().await;
    server.emulation_manager.close_all().await;
    server.procmon_manager.close_all().await;
    server.ghidra_manager.close_all().await;
    server.binja_manager.close_all().await;
    server.network_manager.close_all().await;
    if interrupted {
        if let Err(error) = result {
            tracing::error!("Error stopping the stdio service: {error}");
            std::process::exit(1);
        }
        std::process::exit(0);
    }
    result
}

async fn run_stdio(server: DebugMcpServer, interrupted: &mut bool) -> anyhow::Result<()> {
    let mut interrupt = std::pin::pin!(async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!("Ctrl-C signal error: {error}");
            std::future::pending::<()>().await;
        }
        *interrupted = true;
        tracing::info!("Ctrl-C received, stopping the stdio service");
    });
    let service = tokio::select! {
        result = server.serve(stdio()) => match result {
            Ok(service) => service,
            Err(ServerInitializeError::ConnectionClosed(_)) => return Ok(()),
            Err(error) => return Err(error.into()),
        },
        () = &mut interrupt => return Ok(()),
    };

    let cancel = service.cancellation_token();
    let mut waiting = std::pin::pin!(service.waiting());
    let reason = tokio::select! {
        result = &mut waiting => result?,
        () = interrupt => {
            cancel.cancel();
            tokio::time::timeout(Duration::from_secs(3), waiting)
                .await
                .context("Timed out stopping the stdio service")??
        }
    };
    if let QuitReason::JoinError(error) = reason {
        return Err(error.into());
    }
    Ok(())
}
