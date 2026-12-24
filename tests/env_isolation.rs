//! Integration tests that mutate process-wide proxy environment variables.
//!
//! Kept in a dedicated test binary with a single sequential test entry point so
//! setting `HTTP_PROXY` / `NO_PROXY` never races with other tests.

use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use opendal::services;
use opendal::Operator;
use opendal_proxy_layer::proxy_error;
use opendal_proxy_layer::ProxyConfig;
use opendal_proxy_layer::ProxyError;
use opendal_proxy_layer::ProxyErrorKind;
use opendal_proxy_layer::ProxyLayer;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
#[cfg(not(target_os = "macos"))]
use tokio::net::TcpSocket;

const ORIGIN_BODY: &str = "hello direct";

const PROXY_ENV_VARS: &[&str] = &[
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
];

struct EnvGuard {
    saved: Vec<(&'static str, Option<String>)>,
}

impl EnvGuard {
    fn set(vars: &[(&'static str, &str)]) -> Self {
        let saved = PROXY_ENV_VARS
            .iter()
            .map(|&k| (k, std::env::var(k).ok()))
            .collect();
        for &k in PROXY_ENV_VARS {
            std::env::remove_var(k);
        }
        for &(k, v) in vars {
            std::env::set_var(k, v);
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, v) in &self.saved {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

struct DeadAddress {
    addr: SocketAddr,
    #[cfg(not(target_os = "macos"))]
    _socket: TcpSocket,
}

#[cfg(not(target_os = "macos"))]
fn dead_address() -> DeadAddress {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = socket.local_addr().unwrap();
    DeadAddress {
        addr,
        _socket: socket,
    }
}

#[cfg(target_os = "macos")]
fn dead_address() -> DeadAddress {
    for port in 1u16..=64 {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        if let Err(err) =
            std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(50))
        {
            if err.kind() == std::io::ErrorKind::ConnectionRefused {
                return DeadAddress { addr };
            }
        }
    }
    panic!("could not find a refused low localhost port on macOS");
}

async fn spawn_origin() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = connections.clone();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    ORIGIN_BODY.len(),
                    ORIGIN_BODY
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.flush().await;
            });
        }
    });

    (addr, connections)
}

async fn check_env_no_proxy_does_not_silently_bypass() {
    let (origin, origin_conns) = spawn_origin().await;
    let dead = dead_address();

    let _env = EnvGuard::set(&[
        ("NO_PROXY", "127.0.0.1,localhost,*"),
        ("no_proxy", "127.0.0.1,localhost,*"),
    ]);

    let layer = ProxyConfig::http(dead.addr.to_string())
        .build_layer()
        .unwrap();
    let op = Operator::new(services::Http::default().endpoint(&format!("http://{origin}")))
        .unwrap()
        .layer(layer);

    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::Unreachable)
    );
    assert_eq!(
        origin_conns.load(Ordering::SeqCst),
        0,
        "NO_PROXY env var must not silently bypass an explicit ProxyConfig"
    );
}

async fn check_direct_layer_ignores_proxy_env_vars() {
    let (origin, origin_conns) = spawn_origin().await;
    let dead = dead_address();
    let dead_url = format!("http://{}", dead.addr);

    let _env = EnvGuard::set(&[
        ("HTTP_PROXY", &dead_url),
        ("http_proxy", &dead_url),
        ("HTTPS_PROXY", &dead_url),
        ("https_proxy", &dead_url),
        ("ALL_PROXY", &dead_url),
        ("all_proxy", &dead_url),
    ]);

    let op = Operator::new(services::Http::default().endpoint(&format!("http://{origin}")))
        .unwrap()
        .layer(ProxyLayer::direct().unwrap());

    assert_eq!(op.read("/file").await.unwrap().to_bytes(), ORIGIN_BODY);
    assert_eq!(origin_conns.load(Ordering::SeqCst), 1);

    // Direct errors must never be tagged as proxy errors.
    let dead_origin = dead_address();
    let op =
        Operator::new(services::Http::default().endpoint(&format!("http://{}", dead_origin.addr)))
            .unwrap()
            .layer(ProxyLayer::direct().unwrap());
    let err = op.read("/file").await.unwrap_err();
    assert!(proxy_error(&err).is_none());
}

#[tokio::test]
async fn proxy_env_isolation_and_direct_layer() {
    check_env_no_proxy_does_not_silently_bypass().await;
    check_direct_layer_ignores_proxy_env_vars().await;
}
