//! End-to-end proof that the layer routes OpenDAL traffic through the proxy.
//!
//! Spins up a minimal SOCKS5 or HTTP proxy plus an origin HTTP server, then
//! drives a real [`Operator`] through them. The negative tests (dead proxy) are
//! what actually prove the traffic is proxied rather than sent direct.

use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use opendal::services;
use opendal::Operator;
use opendal_proxy_layer::ProxyConfig;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::net::TcpStream;

const ORIGIN_BODY: &str = "hello from origin";

/// Credentials a proxy will demand when started in authenticating mode.
struct Credentials {
    username: String,
    password: String,
}

impl Credentials {
    fn new(username: &str, password: &str) -> Self {
        Self {
            username: username.to_string(),
            password: password.to_string(),
        }
    }

    /// The value expected in a `Proxy-Authorization` header.
    fn basic_header(&self) -> String {
        use base64::Engine;
        let raw = format!("{}:{}", self.username, self.password);
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(raw)
        )
    }
}

/// A running proxy plus a counter of the requests it has served.
struct ProxyHandle {
    addr: std::net::SocketAddr,
    served: Arc<AtomicUsize>,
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

/// Bind and immediately drop, yielding a port nothing is listening on.
async fn dead_address() -> std::net::SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
}

/// Builds the operator through the `opendal` facade on purpose: the layer is
/// written against `opendal-core`, so this also proves the two agree on types.
fn http_operator(endpoint: std::net::SocketAddr, config: ProxyConfig) -> Operator {
    Operator::new(services::Http::default().endpoint(&format!("http://{endpoint}")))
        .unwrap()
        .layer(config.build_layer().unwrap())
}

/// Memory has no HTTP transport, so this asserts the layering itself is
/// transparent rather than that traffic is proxied.
#[tokio::test]
async fn layering_a_transport_less_service_is_harmless() {
    let op = Operator::new(services::Memory::default())
        .unwrap()
        .layer(ProxyConfig::socks5("127.0.0.1:1080").build_layer().unwrap());

    op.write("test", "data").await.unwrap();
    assert_eq!(op.read("test").await.unwrap().to_bytes(), "data");
}

// ---------------------------------------------------------------------------
// SOCKS5
// ---------------------------------------------------------------------------

/// Serve a SOCKS5 proxy, optionally requiring username/password auth.
async fn spawn_socks5(credentials: Option<Credentials>) -> ProxyHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = Arc::new(AtomicUsize::new(0));

    let counter = served.clone();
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

    ProxyHandle { addr, served }
}

/// Perform the SOCKS5 handshake, then relay bytes to the requested target.
///
/// `served` is bumped as soon as CONNECT succeeds — not after relaying, since
/// a pooled keep-alive connection may stay open well past the response.
async fn handle_socks5(
    mut client: TcpStream,
    credentials: Option<&Credentials>,
    served: Arc<AtomicUsize>,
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
    served.fetch_add(1, Ordering::SeqCst);

    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

#[tokio::test]
async fn socks5_routes_traffic_through_the_proxy() {
    let origin = spawn_origin().await;
    let proxy = spawn_socks5(None).await;

    let op = http_operator(origin, ProxyConfig::socks5(proxy.addr.to_string()));
    let content = op.read("/file").await.unwrap();

    assert_eq!(content.to_bytes(), ORIGIN_BODY);
    assert_eq!(
        proxy.served.load(Ordering::SeqCst),
        1,
        "request did not go through the proxy"
    );
}

#[tokio::test]
async fn socks5_authenticates_against_the_proxy() {
    let origin = spawn_origin().await;
    let proxy = spawn_socks5(Some(Credentials::new("user", "secret"))).await;

    let op = http_operator(
        origin,
        ProxyConfig::socks5(proxy.addr.to_string()).with_auth("user", "secret"),
    );
    let content = op.read("/file").await.unwrap();

    assert_eq!(content.to_bytes(), ORIGIN_BODY);
    assert_eq!(proxy.served.load(Ordering::SeqCst), 1);
}

/// Credentials embedded in the URL must reach the proxy handshake.
#[tokio::test]
async fn socks5_authenticates_from_url_userinfo() {
    let origin = spawn_origin().await;
    let proxy = spawn_socks5(Some(Credentials::new("user", "secret"))).await;

    let config = ProxyConfig::from_url(format!("socks5h://user:secret@{}", proxy.addr)).unwrap();
    let content = http_operator(origin, config).read("/file").await.unwrap();

    assert_eq!(content.to_bytes(), ORIGIN_BODY);
    assert_eq!(proxy.served.load(Ordering::SeqCst), 1);
}

/// Local-DNS mode must still work: reqwest resolves and sends an IPv4 literal.
#[tokio::test]
async fn socks5_local_dns_mode_sends_ipv4_target() {
    let origin = spawn_origin().await;
    let proxy = spawn_socks5(None).await;

    let op = http_operator(
        origin,
        ProxyConfig::socks5(proxy.addr.to_string()).remote_dns(false),
    );
    let content = op.read("/file").await.unwrap();

    assert_eq!(content.to_bytes(), ORIGIN_BODY);
    assert_eq!(proxy.served.load(Ordering::SeqCst), 1);
}

/// The origin is reachable directly, so a failure here can only mean the
/// request really was routed at the (dead) proxy.
#[tokio::test]
async fn socks5_fails_when_the_proxy_is_unreachable() {
    let origin = spawn_origin().await;
    let dead = dead_address().await;

    let op = http_operator(
        origin,
        ProxyConfig::socks5(dead.to_string()).connect_timeout(Duration::from_secs(2)),
    );

    assert!(
        op.read("/file").await.is_err(),
        "request bypassed the proxy and reached the origin directly"
    );
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

/// Serve an HTTP proxy, optionally requiring `Proxy-Authorization`.
///
/// Only the absolute-form path is implemented, which is what clients use for
/// plaintext `http://` destinations. HTTPS destinations would arrive as
/// CONNECT and are covered by the SOCKS5 tunnel tests instead.
async fn spawn_http_proxy(credentials: Option<Credentials>) -> ProxyHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = Arc::new(AtomicUsize::new(0));

    let counter = served.clone();
    let credentials = Arc::new(credentials);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let counter = counter.clone();
            let credentials = credentials.clone();
            tokio::spawn(async move {
                let _ = handle_http_proxy(stream, credentials.as_ref().as_ref(), counter).await;
            });
        }
    });

    ProxyHandle { addr, served }
}

async fn handle_http_proxy(
    mut client: TcpStream,
    credentials: Option<&Credentials>,
    served: Arc<AtomicUsize>,
) -> std::io::Result<()> {
    // Read the request head; the body is irrelevant for these GETs.
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if client.read_exact(&mut byte).await.is_err() {
            return Ok(());
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).to_string();

    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();

    if let Some(expected) = credentials {
        let header = head
            .split("\r\n")
            .find_map(|line| line.strip_prefix("proxy-authorization: "))
            .or_else(|| {
                head.split("\r\n")
                    .find_map(|line| line.strip_prefix("Proxy-Authorization: "))
            })
            .expect("client did not send Proxy-Authorization");
        assert_eq!(header, expected.basic_header());
    }

    // Absolute-form target, e.g. `http://127.0.0.1:5678/file`.
    let rest = target
        .strip_prefix("http://")
        .expect("expected an absolute-form proxy request");
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_string()),
    };

    let mut upstream = TcpStream::connect(authority).await?;
    served.fetch_add(1, Ordering::SeqCst);

    // Rewrite to origin-form and drop the proxy-only headers.
    let mut forwarded = format!("{method} {path} HTTP/1.1\r\n");
    for line in lines {
        if line.is_empty() || line.to_ascii_lowercase().starts_with("proxy-") {
            continue;
        }
        forwarded.push_str(line);
        forwarded.push_str("\r\n");
    }
    forwarded.push_str("\r\n");
    upstream.write_all(forwarded.as_bytes()).await?;

    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

#[tokio::test]
async fn http_routes_traffic_through_the_proxy() {
    let origin = spawn_origin().await;
    let proxy = spawn_http_proxy(None).await;

    let op = http_operator(origin, ProxyConfig::http(proxy.addr.to_string()));
    let content = op.read("/file").await.unwrap();

    assert_eq!(content.to_bytes(), ORIGIN_BODY);
    assert_eq!(
        proxy.served.load(Ordering::SeqCst),
        1,
        "request did not go through the proxy"
    );
}

#[tokio::test]
async fn http_authenticates_against_the_proxy() {
    let origin = spawn_origin().await;
    let proxy = spawn_http_proxy(Some(Credentials::new("user", "secret"))).await;

    let op = http_operator(
        origin,
        ProxyConfig::http(proxy.addr.to_string()).with_auth("user", "secret"),
    );
    let content = op.read("/file").await.unwrap();

    assert_eq!(content.to_bytes(), ORIGIN_BODY);
    assert_eq!(proxy.served.load(Ordering::SeqCst), 1);
}

/// `from_url` must drive the HTTP path too, credentials included.
#[tokio::test]
async fn http_authenticates_from_url_userinfo() {
    let origin = spawn_origin().await;
    let proxy = spawn_http_proxy(Some(Credentials::new("user", "secret"))).await;

    let config = ProxyConfig::from_url(format!("http://user:secret@{}", proxy.addr)).unwrap();
    let content = http_operator(origin, config).read("/file").await.unwrap();

    assert_eq!(content.to_bytes(), ORIGIN_BODY);
    assert_eq!(proxy.served.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_fails_when_the_proxy_is_unreachable() {
    let origin = spawn_origin().await;
    let dead = dead_address().await;

    let op = http_operator(
        origin,
        ProxyConfig::http(dead.to_string()).connect_timeout(Duration::from_secs(2)),
    );

    assert!(
        op.read("/file").await.is_err(),
        "request bypassed the proxy and reached the origin directly"
    );
}
