//! End-to-end proof that the layer routes OpenDAL traffic through the proxy.
//!
//! Spins up a minimal SOCKS5 or HTTP proxy plus origin HTTP and HTTPS servers,
//! then drives a real [`Operator`] through them. The negative tests (dead proxy
//! and rejected credentials) are what prove traffic is proxied rather than sent
//! direct.

use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use std::time::SystemTime;

use opendal::services;
use opendal::Operator;
use opendal_proxy_layer::ProxyConfig;
use opendal_proxy_layer::ProxyLayer;
use rcgen::BasicConstraints;
use rcgen::CertificateParams;
use rcgen::DistinguishedName;
use rcgen::DnType;
use rcgen::ExtendedKeyUsagePurpose;
use rcgen::IsCa;
use rcgen::Issuer;
use rcgen::KeyPair;
use rcgen::KeyUsagePurpose;
use rcgen::SanType;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
#[cfg(not(target_os = "macos"))]
use tokio::net::TcpSocket;
use tokio::net::TcpStream;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::PrivateKeyDer;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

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

/// A running proxy plus a counter of the requests/tunnels it has served.
struct ProxyHandle {
    addr: std::net::SocketAddr,
    served: Arc<AtomicUsize>,
    connect_targets: Arc<Mutex<Vec<String>>>,
}

/// A running origin server plus a counter of TCP connections it accepted.
struct OriginHandle {
    addr: std::net::SocketAddr,
    connections: Arc<AtomicUsize>,
}

/// Ephemeral CA + server TLS config generated at runtime for HTTPS tests.
struct TestTls {
    ca_pem: String,
    server_config: Arc<ServerConfig>,
}

fn generate_test_tls() -> TestTls {
    let now = SystemTime::now();
    let not_before = now - Duration::from_secs(3600);
    // Keep leaf validity short so platform verifiers (e.g. macOS SecureTransport) accept it.
    let not_after = now + Duration::from_secs(7 * 86_400);

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.not_before = not_before.into();
    ca_params.not_after = not_after.into();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "opendal-proxy-layer test CA");
    ca_params.distinguished_name = ca_dn;

    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let mut leaf_params = CertificateParams::default();
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.subject_alt_names = vec![
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        SanType::DnsName("localhost".try_into().unwrap()),
    ];
    leaf_params.not_before = not_before.into();
    leaf_params.not_after = not_after.into();
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, "127.0.0.1");
    leaf_params.distinguished_name = leaf_dn;

    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    let mut server_config =
        ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_cert.der().clone()],
                PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap(),
            )
            .unwrap();
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];

    TestTls {
        ca_pem: ca_cert.pem(),
        server_config: Arc::new(server_config),
    }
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

/// Serve an origin HTTPS server backed by an ephemeral in-memory CA and leaf cert.
async fn spawn_https_origin() -> (OriginHandle, String) {
    let tls = generate_test_tls();
    let acceptor = TlsAcceptor::from(tls.server_config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));

    let counter = connections.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            // Count every TCP connection before TLS handshake so direct fallback
            // attempts are caught even if TLS fails.
            counter.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = [0u8; 1024];
                let _ = tls_stream.read(&mut buf).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    ORIGIN_BODY.len(),
                    ORIGIN_BODY
                );
                let _ = tls_stream.write_all(response.as_bytes()).await;
                let _ = tls_stream.flush().await;
                let _ = tls_stream.shutdown().await;
            });
        }
    });

    (OriginHandle { addr, connections }, tls.ca_pem)
}

/// A reserved unreachable localhost address that cannot be stolen by parallel
/// tests calling `bind("127.0.0.1:0")`.
struct DeadAddress {
    addr: std::net::SocketAddr,
    #[cfg(not(target_os = "macos"))]
    _socket: TcpSocket,
}

/// Reserve a localhost port without calling `listen`, so connection attempts
/// are refused while no parallel test can claim the same port.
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

/// On macOS/XNU, a bound-but-not-listening TCP socket drops SYNs instead of
/// sending RST. Pick a low non-ephemeral port that refuses immediately.
#[cfg(target_os = "macos")]
fn dead_address() -> DeadAddress {
    for port in 1u16..=64 {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        if let Err(err) = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(50)) {
            if err.kind() == std::io::ErrorKind::ConnectionRefused {
                return DeadAddress { addr };
            }
        }
    }
    panic!("could not find a refused low localhost port on macOS");
}

/// Builds the operator through the `opendal` facade on purpose: the layer is
/// written against `opendal-core`, so this also proves the two agree on types.
fn http_operator(endpoint: std::net::SocketAddr, config: ProxyConfig) -> Operator {
    Operator::new(services::Http::default().endpoint(&format!("http://{endpoint}")))
        .unwrap()
        .layer(config.build_layer().unwrap())
}

/// Builds an HTTPS operator that trusts the ephemeral test CA via
/// [`ProxyConfig::build_layer_with`] and `reqwest::ClientBuilder::add_root_certificate`.
fn https_operator(
    endpoint: std::net::SocketAddr,
    config: &ProxyConfig,
    ca_pem: &str,
) -> (Operator, ProxyLayer) {
    let cert = reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap();
    let layer = config
        .build_layer_with(reqwest::Client::builder().add_root_certificate(cert))
        .unwrap();
    let op = Operator::new(services::Http::default().endpoint(&format!("https://{endpoint}")))
        .unwrap()
        .layer(layer.clone());
    (op, layer)
}

fn assert_no_password_leak(
    password: &str,
    err: &opendal::Error,
    config: &ProxyConfig,
    layer: &ProxyLayer,
) {
    let display = format!("{err}");
    let debug = format!("{err:?}");
    let config_debug = format!("{config:?}");
    let layer_debug = format!("{layer:?}");
    assert!(
        !display.contains(password),
        "error Display leaked proxy password: {display}"
    );
    assert!(
        !debug.contains(password),
        "error Debug leaked proxy password: {debug}"
    );
    assert!(
        !config_debug.contains(password),
        "ProxyConfig Debug leaked proxy password: {config_debug}"
    );
    assert!(
        !layer_debug.contains(password),
        "ProxyLayer Debug leaked proxy password: {layer_debug}"
    );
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

    ProxyHandle {
        addr,
        served,
        connect_targets: Arc::new(Mutex::new(Vec::new())),
    }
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
    if head[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;

    match credentials {
        None => client.write_all(&[0x05, 0x00]).await?,
        Some(expected) => {
            if !methods.contains(&0x02) {
                // No acceptable authentication methods.
                client.write_all(&[0x05, 0xFF]).await?;
                client.flush().await?;
                return Ok(());
            }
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

            if username != expected.username.as_bytes() || password != expected.password.as_bytes()
            {
                client.write_all(&[0x01, 0x01]).await?;
                client.flush().await?;
                return Ok(());
            }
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
    let dead = dead_address();

    let op = http_operator(
        origin,
        ProxyConfig::socks5(dead.addr.to_string()).connect_timeout(Duration::from_secs(2)),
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
/// Handles both absolute-form requests (for plaintext `http://` targets) and
/// `CONNECT host:port` tunnels (for `https://` targets).
async fn spawn_http_proxy(credentials: Option<Credentials>) -> ProxyHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = Arc::new(AtomicUsize::new(0));
    let connect_targets = Arc::new(Mutex::new(Vec::new()));

    let counter = served.clone();
    let targets = connect_targets.clone();
    let credentials = Arc::new(credentials);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let counter = counter.clone();
            let targets = targets.clone();
            let credentials = credentials.clone();
            tokio::spawn(async move {
                let _ = handle_http_proxy(stream, credentials.as_ref().as_ref(), counter, targets)
                    .await;
            });
        }
    });

    ProxyHandle {
        addr,
        served,
        connect_targets,
    }
}

async fn handle_http_proxy(
    mut client: TcpStream,
    credentials: Option<&Credentials>,
    served: Arc<AtomicUsize>,
    connect_targets: Arc<Mutex<Vec<String>>>,
) -> std::io::Result<()> {
    // Read the request head; the body is irrelevant for these GETs and CONNECTs.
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
        let header = head.split("\r\n").find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("proxy-authorization")
                .then(|| value.trim())
        });
        if header != Some(expected.basic_header().as_str()) {
            client
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                      Proxy-Authenticate: Basic realm=\"test\"\r\n\
                      Content-Length: 0\r\n\
                      Connection: close\r\n\r\n",
                )
                .await?;
            client.flush().await?;
            return Ok(());
        }
    }

    if method == "CONNECT" {
        connect_targets.lock().unwrap().push(target.to_string());
        let mut upstream = TcpStream::connect(target).await?;
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        client.flush().await?;
        served.fetch_add(1, Ordering::SeqCst);

        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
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

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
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
    let dead = dead_address();

    let op = http_operator(
        origin,
        ProxyConfig::http(dead.addr.to_string()).connect_timeout(Duration::from_secs(2)),
    );

    assert!(
        op.read("/file").await.is_err(),
        "request bypassed the proxy and reached the origin directly"
    );
}

/// `with_auth` must override credentials already embedded in an HTTP proxy URL.
#[tokio::test]
async fn http_with_auth_overrides_url_userinfo() {
    let origin = spawn_origin().await;
    let proxy = spawn_http_proxy(Some(Credentials::new("good-user", "good-secret"))).await;

    let config = ProxyConfig::from_url(format!("http://stale-user:stale-secret@{}", proxy.addr))
        .unwrap()
        .with_auth("good-user", "good-secret");
    let content = http_operator(origin, config).read("/file").await.unwrap();

    assert_eq!(content.to_bytes(), ORIGIN_BODY);
    assert_eq!(proxy.served.load(Ordering::SeqCst), 1);
}

/// `with_auth` must override credentials already embedded in a SOCKS5 proxy URL.
#[tokio::test]
async fn socks5_with_auth_overrides_url_userinfo() {
    let origin = spawn_origin().await;
    let proxy = spawn_socks5(Some(Credentials::new("good-user", "good-secret"))).await;

    let config = ProxyConfig::from_url(format!("socks5h://stale-user:stale-secret@{}", proxy.addr))
        .unwrap()
        .with_auth("good-user", "good-secret");
    let content = http_operator(origin, config).read("/file").await.unwrap();

    assert_eq!(content.to_bytes(), ORIGIN_BODY);
    assert_eq!(proxy.served.load(Ordering::SeqCst), 1);
}

// ---------------------------------------------------------------------------
// HTTPS targets
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_proxy_tunnels_https_via_connect() {
    let (origin, ca_pem) = spawn_https_origin().await;
    let proxy = spawn_http_proxy(None).await;

    let config = ProxyConfig::http(proxy.addr.to_string());
    let (op, _) = https_operator(origin.addr, &config, &ca_pem);
    let content = op.read("/file").await.unwrap();

    assert_eq!(content.to_bytes(), ORIGIN_BODY);
    assert_eq!(
        proxy.connect_targets.lock().unwrap().as_slice(),
        [origin.addr.to_string()],
        "HTTP proxy did not receive CONNECT for the HTTPS origin"
    );
    assert_eq!(proxy.served.load(Ordering::SeqCst), 1);
    assert_eq!(origin.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_proxy_authenticates_https_connect() {
    let (origin, ca_pem) = spawn_https_origin().await;
    let proxy = spawn_http_proxy(Some(Credentials::new("user", "secret"))).await;

    let config = ProxyConfig::http(proxy.addr.to_string()).with_auth("user", "secret");
    let (op, _) = https_operator(origin.addr, &config, &ca_pem);
    let content = op.read("/file").await.unwrap();

    assert_eq!(content.to_bytes(), ORIGIN_BODY);
    assert_eq!(
        proxy.connect_targets.lock().unwrap().as_slice(),
        [origin.addr.to_string()]
    );
    assert_eq!(proxy.served.load(Ordering::SeqCst), 1);
    assert_eq!(origin.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn socks5_routes_https_traffic_through_the_proxy() {
    let (origin, ca_pem) = spawn_https_origin().await;
    let proxy = spawn_socks5(None).await;

    let config = ProxyConfig::socks5(proxy.addr.to_string());
    let (op, _) = https_operator(origin.addr, &config, &ca_pem);
    let content = op.read("/file").await.unwrap();

    assert_eq!(content.to_bytes(), ORIGIN_BODY);
    assert_eq!(proxy.served.load(Ordering::SeqCst), 1);
    assert_eq!(origin.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn https_fails_without_direct_fallback_when_http_proxy_is_unreachable() {
    let (origin, ca_pem) = spawn_https_origin().await;
    let dead = dead_address();

    let config = ProxyConfig::http(dead.addr.to_string()).connect_timeout(Duration::from_secs(2));
    let (op, _) = https_operator(origin.addr, &config, &ca_pem);

    assert!(
        op.read("/file").await.is_err(),
        "HTTPS request bypassed dead HTTP proxy"
    );
    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        0,
        "HTTPS origin received a direct connection despite dead HTTP proxy"
    );
}

#[tokio::test]
async fn https_fails_without_direct_fallback_when_socks5_proxy_is_unreachable() {
    let (origin, ca_pem) = spawn_https_origin().await;
    let dead = dead_address();

    let config = ProxyConfig::socks5(dead.addr.to_string()).connect_timeout(Duration::from_secs(2));
    let (op, _) = https_operator(origin.addr, &config, &ca_pem);

    assert!(
        op.read("/file").await.is_err(),
        "HTTPS request bypassed dead SOCKS5 proxy"
    );
    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        0,
        "HTTPS origin received a direct connection despite dead SOCKS5 proxy"
    );
}

#[tokio::test]
async fn https_fails_when_http_proxy_auth_is_missing() {
    let (origin, ca_pem) = spawn_https_origin().await;
    let proxy = spawn_http_proxy(Some(Credentials::new("user", "correct-secret"))).await;

    let config = ProxyConfig::http(proxy.addr.to_string());
    let (op, _) = https_operator(origin.addr, &config, &ca_pem);

    assert!(op.read("/file").await.is_err());
    assert_eq!(proxy.served.load(Ordering::SeqCst), 0);
    assert_eq!(origin.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn https_fails_when_http_proxy_auth_is_wrong_without_leaking_password() {
    let (origin, ca_pem) = spawn_https_origin().await;
    let proxy = spawn_http_proxy(Some(Credentials::new("user", "correct-secret"))).await;

    let wrong_pass = "wrong-http-secret-407";
    let config = ProxyConfig::http(proxy.addr.to_string()).with_auth("user", wrong_pass);
    let (op, layer) = https_operator(origin.addr, &config, &ca_pem);
    let err = op.read("/file").await.unwrap_err();
    assert_no_password_leak(wrong_pass, &err, &config, &layer);

    let wrong_url_pass = "wrong-http-url-secret-407";
    let url_config =
        ProxyConfig::from_url(format!("http://user:{wrong_url_pass}@{}", proxy.addr)).unwrap();
    let (url_op, url_layer) = https_operator(origin.addr, &url_config, &ca_pem);
    let url_err = url_op.read("/file").await.unwrap_err();
    assert_no_password_leak(wrong_url_pass, &url_err, &url_config, &url_layer);

    assert_eq!(proxy.served.load(Ordering::SeqCst), 0);
    assert_eq!(origin.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn https_fails_when_socks5_proxy_auth_is_missing_or_wrong_without_leaking_password() {
    let (origin, ca_pem) = spawn_https_origin().await;
    let proxy = spawn_socks5(Some(Credentials::new("user", "correct-secret"))).await;

    // Missing credentials.
    let no_auth_config = ProxyConfig::socks5(proxy.addr.to_string());
    let (no_auth_op, _) = https_operator(origin.addr, &no_auth_config, &ca_pem);
    assert!(no_auth_op.read("/file").await.is_err());

    // Wrong credentials via `with_auth`.
    let wrong_pass = "wrong-socks5-secret";
    let config = ProxyConfig::socks5(proxy.addr.to_string()).with_auth("user", wrong_pass);
    let (op, layer) = https_operator(origin.addr, &config, &ca_pem);
    let err = op.read("/file").await.unwrap_err();
    assert_no_password_leak(wrong_pass, &err, &config, &layer);

    // Wrong credentials via URL userinfo.
    let wrong_url_pass = "wrong-socks5-url-secret";
    let url_config =
        ProxyConfig::from_url(format!("socks5h://user:{wrong_url_pass}@{}", proxy.addr)).unwrap();
    let (url_op, url_layer) = https_operator(origin.addr, &url_config, &ca_pem);
    let url_err = url_op.read("/file").await.unwrap_err();
    assert_no_password_leak(wrong_url_pass, &url_err, &url_config, &url_layer);

    assert_eq!(proxy.served.load(Ordering::SeqCst), 0);
    assert_eq!(origin.connections.load(Ordering::SeqCst), 0);
}
