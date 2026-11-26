use rmcp::{transport::stdio, ServiceExt};
use std::sync::Arc;
use umbra::server::DebugMcpServer;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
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
    let session_manager = Arc::clone(&server.session_manager);
    let ttd_manager = Arc::clone(&server.ttd_manager);
    let static_manager = Arc::clone(&server.static_manager);

    let service = server.serve(stdio()).await?;

    {
        let sm = Arc::clone(&session_manager);
        let tm = Arc::clone(&ttd_manager);
        let st = Arc::clone(&static_manager);
        tokio::spawn(async move {
            if let Err(e) = tokio::signal::ctrl_c().await {
                tracing::error!("Ctrl-C signal error: {}", e);
                return;
            }
            tracing::info!("Ctrl-C received; detaching sessions and closing traces...");
            if let Err(e) = sm.destroy_all().await {
                tracing::error!("Error during shutdown: {}", e);
            }
            tm.close_all().await;
            if let Err(e) = st.close_all().await {
                tracing::error!("Error closing static sessions: {}", e);
            }
            std::process::exit(0);
        });
    }

    let wait_result = service.waiting().await;
    tracing::info!("stdin closed; detaching sessions and closing traces...");
    if let Err(e) = session_manager.destroy_all().await {
        tracing::error!("Error during shutdown: {}", e);
    }
    ttd_manager.close_all().await;
    if let Err(e) = static_manager.close_all().await {
        tracing::error!("Error closing static sessions: {}", e);
    }
    wait_result?;
    Ok(())
}
