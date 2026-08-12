//! End-to-end proof that the layer routes OpenDAL traffic through the proxy.
//!
//! Spins up a minimal SOCKS5 server plus an origin HTTP server, then drives a
//! real [`Operator`] through them. The negative test (dead proxy) is what
//! actually proves the traffic is proxied rather than sent direct.

use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use opendal::services;
use opendal::Operator;
use opendal_socks5_layer::Socks5Config;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::net::TcpStream;

const ORIGIN_BODY: &str = "hello from origin";

/// Credentials the proxy will demand when started in authenticating mode.
struct Credentials {
    username: String,
    password: String,
}

/// A minimal SOCKS5 server, just enough to serve CONNECT for these tests.
struct ProxyHandle {
    addr: std::net::SocketAddr,
    connections: Arc<AtomicUsize>,
}

/// Serve an origin HTTP server that answers every request with `ORIGIN_BODY`.
async fn spawn_origin() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                // Read the request head; we do not care about its contents.
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{}",
                    ORIGIN_BODY.len(),
                    ORIGIN_BODY
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.flush().await;
            });
        }
    });

    addr
}

/// Serve a SOCKS5 proxy, optionally requiring username/password auth.
async fn spawn_proxy(credentials: Option<Credentials>) -> ProxyHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));

    let counter = connections.clone();
    let credentials = Arc::new(credentials);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let counter = counter.clone();
            let credentials = credentials.clone();
            tokio::spawn(async move {
                let _ = handle_socks5(stream, credentials.as_ref().as_ref(), counter).await;
            });
        }
    });

    ProxyHandle { addr, connections }
}

/// Perform the SOCKS5 handshake, then relay bytes to the requested target.
///
/// `connections` is bumped as soon as CONNECT succeeds — not after relaying,
/// since a pooled keep-alive connection may stay open well past the response.
async fn handle_socks5(
    mut client: TcpStream,
    credentials: Option<&Credentials>,
    connections: Arc<AtomicUsize>,
) -> std::io::Result<()> {
    // Greeting: VER, NMETHODS, METHODS[]
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    assert_eq!(head[0], 0x05, "expected SOCKS5 greeting");
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;

    match credentials {
        None => client.write_all(&[0x05, 0x00]).await?,
        Some(expected) => {
            assert!(
                methods.contains(&0x02),
                "client did not offer username/password auth"
            );
            client.write_all(&[0x05, 0x02]).await?;

            // Auth: VER, ULEN, UNAME, PLEN, PASSWD
            let mut auth_head = [0u8; 2];
            client.read_exact(&mut auth_head).await?;
            let mut username = vec![0u8; auth_head[1] as usize];
            client.read_exact(&mut username).await?;
            let mut plen = [0u8; 1];
            client.read_exact(&mut plen).await?;
            let mut password = vec![0u8; plen[0] as usize];
            client.read_exact(&mut password).await?;

            assert_eq!(username, expected.username.as_bytes());
            assert_eq!(password, expected.password.as_bytes());
            client.write_all(&[0x01, 0x00]).await?;
        }
    }

    // Request: VER, CMD, RSV, ATYP, ADDR, PORT
    let mut request = [0u8; 4];
    client.read_exact(&mut request).await?;
    assert_eq!(request[1], 0x01, "only CONNECT is supported");

    let host = match request[3] {
        // IPv4 literal.
        0x01 => {
            let mut octets = [0u8; 4];
            client.read_exact(&mut octets).await?;
            std::net::Ipv4Addr::from(octets).to_string()
        }
        // Domain name: `socks5h` sends the unresolved host here.
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            client.read_exact(&mut domain).await?;
            String::from_utf8_lossy(&domain).to_string()
        }
        atyp => panic!("unsupported ATYP: {atyp}"),
    };

    let mut port = [0u8; 2];
    client.read_exact(&mut port).await?;
    let port = u16::from_be_bytes(port);

    let mut upstream = TcpStream::connect((host.as_str(), port)).await?;

    // Success reply with a dummy bound address.
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    connections.fetch_add(1, Ordering::SeqCst);

    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

fn http_operator(endpoint: std::net::SocketAddr, config: Socks5Config) -> Operator {
    Operator::new(services::Http::default().endpoint(&format!("http://{endpoint}")))
        .unwrap()
        .layer(config.build_layer().unwrap())
        .finish()
}

#[tokio::test]
async fn routes_traffic_through_the_proxy() {
    let origin = spawn_origin().await;
    let proxy = spawn_proxy(None).await;

    let op = http_operator(origin, Socks5Config::new(proxy.addr.to_string()));
    let content = op.read("/file").await.unwrap();

    assert_eq!(content.to_bytes(), ORIGIN_BODY);
    assert_eq!(
        proxy.connections.load(Ordering::SeqCst),
        1,
        "request did not go through the proxy"
    );
}

#[tokio::test]
async fn authenticates_against_the_proxy() {
    let origin = spawn_origin().await;
    let proxy = spawn_proxy(Some(Credentials {
        username: "user".to_string(),
        password: "secret".to_string(),
    }))
    .await;

    let op = http_operator(
        origin,
        Socks5Config::new(proxy.addr.to_string()).with_auth("user", "secret"),
    );
    let content = op.read("/file").await.unwrap();

    assert_eq!(content.to_bytes(), ORIGIN_BODY);
    assert_eq!(proxy.connections.load(Ordering::SeqCst), 1);
}

/// The origin is reachable directly, so a failure here can only mean the
/// request really was routed at the (dead) proxy.
#[tokio::test]
async fn fails_when_the_proxy_is_unreachable() {
    let origin = spawn_origin().await;

    // Bind and immediately drop to obtain a port nothing is listening on.
    let dead = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();

    let op = http_operator(
        origin,
        Socks5Config::new(dead.to_string()).connect_timeout(Duration::from_secs(2)),
    );

    assert!(
        op.read("/file").await.is_err(),
        "request bypassed the proxy and reached the origin directly"
    );
}

/// Local-DNS mode must still work: reqwest resolves and sends an IPv4 literal.
#[tokio::test]
async fn local_dns_mode_sends_ipv4_target() {
    let origin = spawn_origin().await;
    let proxy = spawn_proxy(None).await;

    let op = http_operator(
        origin,
        Socks5Config::new(proxy.addr.to_string()).remote_dns(false),
    );
    let content = op.read("/file").await.unwrap();

    assert_eq!(content.to_bytes(), ORIGIN_BODY);
    assert_eq!(proxy.connections.load(Ordering::SeqCst), 1);
}
