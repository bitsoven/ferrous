use std::{
    net::{SocketAddr, TcpListener as StdTcpListener},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::oneshot,
};

use super::FakeBackend;
use crate::{ApiConfig, serve};

async fn connect(port: u16) -> TcpStream {
    for _ in 0..100 {
        if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
            return stream;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("server did not start on port {port}");
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_responds_and_shuts_down_gracefully() {
    let port = {
        let probe = StdTcpListener::bind("127.0.0.1:0").expect("probe binds");
        probe.local_addr().expect("probe addr").port()
    };
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(serve(
        FakeBackend::new(),
        addr,
        ApiConfig::default(),
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    {
        let mut stream = connect(port).await;
        let request = b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        stream.write_all(request).await.expect("request writes");
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .await
            .expect("response reads");
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(
            response.contains("\"version\":\"0.0.0-test\""),
            "{response}"
        );
    }

    {
        let body = r#"{"category":"gaming","minutes":30}"#;
        let request = format!(
            "POST /api/time-requests HTTP/1.1\r\nHost: localhost\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        let mut stream = connect(port).await;
        stream
            .write_all(request.as_bytes())
            .await
            .expect("request writes");
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .await
            .expect("response reads");
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(
            response.contains("\"clientIp\":\"127.0.0.1\""),
            "{response}"
        );
    }

    shutdown_tx.send(()).expect("shutdown sends");
    let joined = server.await.expect("server task joins");
    assert!(joined.is_ok(), "serve returned an error: {joined:?}");
}
