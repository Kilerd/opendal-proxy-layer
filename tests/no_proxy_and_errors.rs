//! End-to-end tests for `no_proxy` rules and [`ProxyErrorKind`] classification.
//!
//! Exercises every `ProxyErrorKind` variant and every "must not misclassify"
//! case over real local TCP/TLS connections (HTTP/HTTPS proxies, SOCKS5
//! proxies, and origin servers) under both `rustls` and `native-tls`.

use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use std::time::SystemTime;

use opendal::services;
use opendal::Operator;
use opendal_proxy_layer::proxy_error;
use opendal_proxy_layer::ProxyConfig;
use opendal_proxy_layer::ProxyError;
use opendal_proxy_layer::ProxyErrorKind;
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
use tokio::io::AsyncRead;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWrite;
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

/// On macOS/XNU, a bound-but-not-listening TCP socket silently drops SYNs
/// (75s ETIMEDOUT) instead of replying with RST. Pick a low non-ephemeral port
/// (never allocated by parallel `bind("127.0.0.1:0")` listeners) that refuses
/// connections immediately.
#[cfg(target_os = "macos")]
fn dead_address() -> DeadAddress {
    for port in 1u16..=64 {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        if let Err(err) = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(50)) {
            if err.kind() == std::io::ErrorKind::ConnectionRefused {
                return DeadAddress { addr };
            }
        }
    }
    panic!("could not find a refused low localhost port on macOS");
}

struct OriginHandle {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
}

struct ProxyHandle {
    addr: SocketAddr,
    served: Arc<AtomicUsize>,
}

struct TestTls {
    ca_pem: String,
    server_config: Arc<ServerConfig>,
}

fn generate_test_tls() -> TestTls {
    let now = SystemTime::now();
    let not_before = now - Duration::from_secs(3600);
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

#[derive(Clone, Copy)]
enum OriginBehavior {
    Ok,
    Status(u16, &'static str),
    SlowResponse(Duration),
    TruncatedBody,
}

async fn write_origin_response<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    behavior: OriginBehavior,
) {
    let mut buf = [0u8; 1024];
    let _ = stream.read(&mut buf).await;
    match behavior {
        OriginBehavior::Ok => {
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                ORIGIN_BODY.len(),
                ORIGIN_BODY
            );
            let _ = stream.write_all(response.as_bytes()).await;
        }
        OriginBehavior::Status(code, reason) => {
            let response = format!(
                "HTTP/1.1 {code} {reason}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            );
            let _ = stream.write_all(response.as_bytes()).await;
        }
        OriginBehavior::SlowResponse(delay) => {
            tokio::time::sleep(delay).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                ORIGIN_BODY.len(),
                ORIGIN_BODY
            );
            let _ = stream.write_all(response.as_bytes()).await;
        }
        OriginBehavior::TruncatedBody => {
            // Advertise 1024 bytes, send only 10, then drop the connection.
            let response =
                "HTTP/1.1 200 OK\r\ncontent-length: 1024\r\nconnection: close\r\n\r\n0123456789";
            let _ = stream.write_all(response.as_bytes()).await;
        }
    }
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

async fn spawn_http_origin(behavior: OriginBehavior) -> OriginHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = connections.clone();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                write_origin_response(stream, behavior).await;
            });
        }
    });

    OriginHandle { addr, connections }
}

async fn spawn_https_origin(behavior: OriginBehavior) -> (OriginHandle, String) {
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
            counter.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                write_origin_response(tls_stream, behavior).await;
            });
        }
    });

    (OriginHandle { addr, connections }, tls.ca_pem)
}

/// Spawn a TCP server that accepts connections and holds them open without
/// writing anything, triggering client-side `connect_timeout`.
async fn spawn_stalled_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    addr
}

/// Spawn a TCP server that responds to every connection with either immediate
/// EOF or non-proxy garbage bytes (simulating a wrong-protocol service port).
async fn spawn_broken_server(garbage: Option<&'static [u8]>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                let _ = stream.read(&mut buf).await;
                if let Some(bytes) = garbage {
                    let _ = stream.write_all(bytes).await;
                    let _ = stream.flush().await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

#[derive(Clone, Copy)]
enum HttpProxyMode {
    Allow,
    RequireAuth,
    RejectConnect(u16, &'static str),
}

async fn spawn_http_proxy(mode: HttpProxyMode) -> ProxyHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = Arc::new(AtomicUsize::new(0));
    let counter = served.clone();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let counter = counter.clone();
            tokio::spawn(async move {
                let _ = handle_http_proxy(stream, mode, counter).await;
            });
        }
    });

    ProxyHandle { addr, served }
}

/// Spawn an `https://` proxy with its own ephemeral TLS certificate.
async fn spawn_https_proxy(mode: HttpProxyMode) -> (ProxyHandle, String) {
    let tls = generate_test_tls();
    let acceptor = TlsAcceptor::from(tls.server_config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = Arc::new(AtomicUsize::new(0));
    let counter = served.clone();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let counter = counter.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let _ = handle_http_proxy(tls_stream, mode, counter).await;
            });
        }
    });

    (ProxyHandle { addr, served }, tls.ca_pem)
}

async fn handle_http_proxy<S: AsyncRead + AsyncWrite + Unpin>(
    mut client: S,
    mode: HttpProxyMode,
    served: Arc<AtomicUsize>,
) -> std::io::Result<()> {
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

    if matches!(mode, HttpProxyMode::RequireAuth) {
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

    if method == "CONNECT" {
        if let HttpProxyMode::RejectConnect(code, reason) = mode {
            let resp = format!(
                "HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            client.write_all(resp.as_bytes()).await?;
            client.flush().await?;
            return Ok(());
        }
        let mut upstream = TcpStream::connect(target).await?;
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        client.flush().await?;
        served.fetch_add(1, Ordering::SeqCst);
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    let rest = target
        .strip_prefix("http://")
        .expect("expected absolute-form HTTP proxy request");
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_string()),
    };

    let mut upstream = TcpStream::connect(authority).await?;
    served.fetch_add(1, Ordering::SeqCst);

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

#[derive(Clone, Copy)]
enum Socks5Mode {
    Allow,
    RejectAuth,
    ReplyStatus(u8),
}

async fn spawn_socks5(mode: Socks5Mode) -> ProxyHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = Arc::new(AtomicUsize::new(0));
    let counter = served.clone();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let counter = counter.clone();
            tokio::spawn(async move {
                let _ = handle_socks5(stream, mode, counter).await;
            });
        }
    });

    ProxyHandle { addr, served }
}

async fn handle_socks5(
    mut client: TcpStream,
    mode: Socks5Mode,
    served: Arc<AtomicUsize>,
) -> std::io::Result<()> {
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;

    if matches!(mode, Socks5Mode::RejectAuth) {
        if !methods.contains(&0x02) {
            client.write_all(&[0x05, 0xFF]).await?;
            client.flush().await?;
            return Ok(());
        }
        client.write_all(&[0x05, 0x02]).await?;
        let mut auth_head = [0u8; 2];
        client.read_exact(&mut auth_head).await?;
        let mut u = vec![0u8; auth_head[1] as usize];
        client.read_exact(&mut u).await?;
        let mut plen = [0u8; 1];
        client.read_exact(&mut plen).await?;
        let mut p = vec![0u8; plen[0] as usize];
        client.read_exact(&mut p).await?;
        client.write_all(&[0x01, 0x01]).await?;
        client.flush().await?;
        return Ok(());
    }

    client.write_all(&[0x05, 0x00]).await?;

    let mut request = [0u8; 4];
    client.read_exact(&mut request).await?;
    let host = match request[3] {
        0x01 => {
            let mut octets = [0u8; 4];
            client.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            client.read_exact(&mut domain).await?;
            String::from_utf8_lossy(&domain).to_string()
        }
        _ => return Ok(()),
    };
    let mut port = [0u8; 2];
    client.read_exact(&mut port).await?;
    let port = u16::from_be_bytes(port);

    if let Socks5Mode::ReplyStatus(rep) = mode {
        client
            .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        client.flush().await?;
        return Ok(());
    }

    let mut upstream = TcpStream::connect((host.as_str(), port)).await?;
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    served.fetch_add(1, Ordering::SeqCst);
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

fn op_for(endpoint: &str, config: &ProxyConfig, ca_pem: Option<&str>) -> (Operator, ProxyLayer) {
    let layer = match ca_pem {
        Some(pem) => {
            let cert = reqwest::Certificate::from_pem(pem.as_bytes()).unwrap();
            config
                .build_layer_with(reqwest::Client::builder().add_root_certificate(cert))
                .unwrap()
        }
        None => config.build_layer().unwrap(),
    };
    let op = Operator::new(services::Http::default().endpoint(endpoint))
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
    assert!(!format!("{err}").contains(password));
    assert!(!format!("{err:?}").contains(password));
    assert!(!format!("{config:?}").contains(password));
    assert!(!format!("{layer:?}").contains(password));
    if let Some(pe) = proxy_error(err) {
        assert!(!format!("{pe}").contains(password));
        assert!(!format!("{pe:?}").contains(password));
    }
}

// ---------------------------------------------------------------------------
// no_proxy rules
// ---------------------------------------------------------------------------

#[tokio::test]
async fn no_proxy_bypasses_matching_ip_cidr_and_domain_rules() {
    let origin = spawn_http_origin(OriginBehavior::Ok).await;
    let dead = dead_address();

    // Matching IP, CIDR, and all-IP CIDR bypass the dead proxy.
    for rule in ["127.0.0.1", "127.0.0.0/8", "0.0.0.0/0, ::/0"] {
        let cfg = ProxyConfig::http(dead.addr.to_string()).no_proxy(rule);
        let (op, _) = op_for(&format!("http://{}", origin.addr), &cfg, None);
        assert_eq!(
            op.read("/file").await.unwrap().to_bytes(),
            ORIGIN_BODY,
            "rule {rule:?} should have bypassed proxy"
        );
    }

    // Matching domain, leading dot, case-insensitive, and `*` bypass for domain URLs.
    let (https_origin, ca_pem) = spawn_https_origin(OriginBehavior::Ok).await;
    for rule in ["localhost", ".localhost", "LOCALHOST", "*"] {
        let cfg = ProxyConfig::http(dead.addr.to_string()).no_proxy(rule);
        let (op, _) = op_for(
            &format!("https://localhost:{}", https_origin.addr.port()),
            &cfg,
            Some(&ca_pem),
        );
        assert_eq!(
            op.read("/file").await.unwrap().to_bytes(),
            ORIGIN_BODY,
            "rule {rule:?} should have bypassed proxy for localhost"
        );
    }

    // Non-matching CIDR still hits the dead proxy and is classified Unreachable.
    let cfg = ProxyConfig::http(dead.addr.to_string()).no_proxy("10.0.0.0/8");
    let (op, _) = op_for(&format!("http://{}", origin.addr), &cfg, None);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::Unreachable)
    );

    // Passing empty string clears a previously configured no_proxy list.
    let cfg = ProxyConfig::http(dead.addr.to_string())
        .no_proxy("127.0.0.1")
        .no_proxy("");
    let (op, _) = op_for(&format!("http://{}", origin.addr), &cfg, None);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::Unreachable)
    );
}

#[tokio::test]
async fn no_proxy_empirical_unsupported_and_wildcard_ip_behavior() {
    let origin = spawn_http_origin(OriginBehavior::Ok).await;
    let proxy = spawn_http_proxy(HttpProxyMode::Allow).await;
    let endpoint = format!("http://{}", origin.addr);

    // `*` matches domains only, not IP literals; port, glob, and `<local>` are unsupported.
    let with_port = format!("127.0.0.1:{}", origin.addr.port());
    for (idx, rule) in ["*", with_port.as_str(), "127.0.0.*", "<local>"]
        .into_iter()
        .enumerate()
    {
        let cfg = ProxyConfig::http(proxy.addr.to_string()).no_proxy(rule);
        let (op, _) = op_for(&endpoint, &cfg, None);
        assert_eq!(op.read("/file").await.unwrap().to_bytes(), ORIGIN_BODY);
        assert_eq!(
            proxy.served.load(Ordering::SeqCst),
            idx + 1,
            "rule {rule:?} should NOT have bypassed proxy for IP literal"
        );
    }

    // Glob `*.localhost` is not supported on domain URLs either.
    let cfg = ProxyConfig::http(proxy.addr.to_string()).no_proxy("*.localhost");
    let (op, _) = op_for(
        &format!("http://localhost:{}", origin.addr.port()),
        &cfg,
        None,
    );
    assert_eq!(op.read("/file").await.unwrap().to_bytes(), ORIGIN_BODY);
    assert_eq!(proxy.served.load(Ordering::SeqCst), 5);
}

// ---------------------------------------------------------------------------
// ProxyErrorKind::Unreachable
// ---------------------------------------------------------------------------

#[tokio::test]
async fn classifies_unreachable_proxies_as_unreachable_and_temporary() {
    let http_origin = spawn_http_origin(OriginBehavior::Ok).await;
    let (https_origin, ca_pem) = spawn_https_origin(OriginBehavior::Ok).await;
    let dead = dead_address();

    // Dead HTTP proxy -> HTTP & HTTPS targets.
    let http_cfg = ProxyConfig::http(dead.addr.to_string());
    let (op, _) = op_for(&format!("http://{}", http_origin.addr), &http_cfg, None);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::Unreachable)
    );
    assert!(err.is_temporary());

    let (op, _) = op_for(
        &format!("https://{}", https_origin.addr),
        &http_cfg,
        Some(&ca_pem),
    );
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::Unreachable)
    );
    assert!(err.is_temporary());

    // Dead SOCKS5 proxy -> HTTP & HTTPS targets.
    let socks_cfg = ProxyConfig::socks5(dead.addr.to_string());
    let (op, _) = op_for(&format!("http://{}", http_origin.addr), &socks_cfg, None);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::Unreachable)
    );
    assert!(err.is_temporary());

    let (op, _) = op_for(
        &format!("https://{}", https_origin.addr),
        &socks_cfg,
        Some(&ca_pem),
    );
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::Unreachable)
    );
    assert!(err.is_temporary());

    // Unresolvable proxy DNS -> HTTP & SOCKS5.
    for cfg in [
        ProxyConfig::http("nonexistent.invalid:8080"),
        ProxyConfig::socks5("nonexistent.invalid:1080"),
    ] {
        let (op, _) = op_for(
            &format!("https://{}", https_origin.addr),
            &cfg,
            Some(&ca_pem),
        );
        let err = op.read("/file").await.unwrap_err();
        assert_eq!(
            proxy_error(&err).map(ProxyError::kind),
            Some(ProxyErrorKind::Unreachable)
        );
        assert!(err.is_temporary());
    }
}

#[tokio::test]
async fn classifies_https_proxy_bad_certificate_as_unreachable() {
    let http_origin = spawn_http_origin(OriginBehavior::Ok).await;
    let (https_origin, origin_ca_pem) = spawn_https_origin(OriginBehavior::Ok).await;
    // The HTTPS proxy uses its own ephemeral CA which is NOT trusted by the client.
    let (https_proxy, _untrusted_proxy_ca) = spawn_https_proxy(HttpProxyMode::Allow).await;

    let cfg = ProxyConfig::https(https_proxy.addr.to_string());

    // Plaintext HTTP target over untrusted `https://` proxy.
    let (op, _) = op_for(&format!("http://{}", http_origin.addr), &cfg, None);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::Unreachable)
    );
    assert!(err.is_temporary());

    // HTTPS target over untrusted `https://` proxy (only origin CA is trusted).
    let (op, _) = op_for(
        &format!("https://{}", https_origin.addr),
        &cfg,
        Some(&origin_ca_pem),
    );
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::Unreachable)
    );
    assert!(err.is_temporary());
    assert_eq!(https_origin.connections.load(Ordering::SeqCst), 0);
}

// ---------------------------------------------------------------------------
// ProxyErrorKind::TimedOut
// ---------------------------------------------------------------------------

#[tokio::test]
async fn classifies_proxy_connect_timeout_as_timed_out_and_temporary() {
    let http_origin = spawn_http_origin(OriginBehavior::Ok).await;
    let (https_origin, ca_pem) = spawn_https_origin(OriginBehavior::Ok).await;
    let stalled = spawn_stalled_server().await;

    // 1. `https://` proxy stalled during TLS handshake (plaintext HTTP target).
    let https_proxy_cfg =
        ProxyConfig::https(stalled.to_string()).connect_timeout(Duration::from_millis(150));
    let (op, _) = op_for(
        &format!("http://{}", http_origin.addr),
        &https_proxy_cfg,
        None,
    );
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::TimedOut)
    );
    assert!(err.is_temporary());

    // 2. HTTP proxy stalled during CONNECT handshake (HTTPS target).
    let http_cfg =
        ProxyConfig::http(stalled.to_string()).connect_timeout(Duration::from_millis(150));
    let (op, _) = op_for(
        &format!("https://{}", https_origin.addr),
        &http_cfg,
        Some(&ca_pem),
    );
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::TimedOut)
    );
    assert!(err.is_temporary());

    // 3. SOCKS5 proxy stalled during handshake (HTTP & HTTPS targets).
    let socks_cfg =
        ProxyConfig::socks5(stalled.to_string()).connect_timeout(Duration::from_millis(150));
    let (op, _) = op_for(&format!("http://{}", http_origin.addr), &socks_cfg, None);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::TimedOut)
    );
    assert!(err.is_temporary());

    let (op, _) = op_for(
        &format!("https://{}", https_origin.addr),
        &socks_cfg,
        Some(&ca_pem),
    );
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::TimedOut)
    );
    assert!(err.is_temporary());
}

// ---------------------------------------------------------------------------
// ProxyErrorKind::AuthFailed (permanent, no password leak)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn classifies_proxy_auth_failures_as_permanent_without_leaking_password() {
    let http_origin = spawn_http_origin(OriginBehavior::Ok).await;
    let (https_origin, ca_pem) = spawn_https_origin(OriginBehavior::Ok).await;
    let http_proxy = spawn_http_proxy(HttpProxyMode::RequireAuth).await;
    let socks_proxy = spawn_socks5(Socks5Mode::RejectAuth).await;

    // 1. Plaintext HTTP target over HTTP proxy -> HTTP 407 response.
    let secret = "plaintext-407-secret";
    let cfg = ProxyConfig::http(http_proxy.addr.to_string()).with_auth("u", secret);
    let (op, layer) = op_for(&format!("http://{}", http_origin.addr), &cfg, None);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::AuthFailed)
    );
    assert!(err.is_permanent());
    assert!(!err.is_temporary());
    assert_no_password_leak(secret, &err, &cfg, &layer);

    // 2. HTTPS target over HTTP proxy -> CONNECT 407.
    let secret = "connect-407-secret";
    let cfg = ProxyConfig::http(http_proxy.addr.to_string()).with_auth("u", secret);
    let (op, layer) = op_for(
        &format!("https://{}", https_origin.addr),
        &cfg,
        Some(&ca_pem),
    );
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::AuthFailed)
    );
    assert!(err.is_permanent());
    assert!(!err.is_temporary());
    assert_no_password_leak(secret, &err, &cfg, &layer);

    // 3. SOCKS5 missing auth (0xFF) & wrong auth (0x01).
    let no_auth_cfg = ProxyConfig::socks5(socks_proxy.addr.to_string());
    let (op, _) = op_for(
        &format!("https://{}", https_origin.addr),
        &no_auth_cfg,
        Some(&ca_pem),
    );
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::AuthFailed)
    );
    assert!(err.is_permanent());

    let secret = "socks5-wrong-secret";
    let wrong_cfg = ProxyConfig::socks5(socks_proxy.addr.to_string()).with_auth("u", secret);
    let (op, layer) = op_for(
        &format!("https://{}", https_origin.addr),
        &wrong_cfg,
        Some(&ca_pem),
    );
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::AuthFailed)
    );
    assert!(err.is_permanent());
    assert_no_password_leak(secret, &err, &wrong_cfg, &layer);
}

// ---------------------------------------------------------------------------
// ProxyErrorKind::Rejected
// ---------------------------------------------------------------------------

#[tokio::test]
async fn classifies_connect_and_socks5_rejections_and_wrong_protocol_ports() {
    let (https_origin, ca_pem) = spawn_https_origin(OriginBehavior::Ok).await;
    let https_endpoint = format!("https://{}", https_origin.addr);

    // HTTP CONNECT returning 403 or 502.
    for (code, reason) in [(403, "Forbidden"), (502, "Bad Gateway")] {
        let proxy = spawn_http_proxy(HttpProxyMode::RejectConnect(code, reason)).await;
        let cfg = ProxyConfig::http(proxy.addr.to_string());
        let (op, _) = op_for(&https_endpoint, &cfg, Some(&ca_pem));
        let err = op.read("/file").await.unwrap_err();
        assert_eq!(
            proxy_error(&err).map(ProxyError::kind),
            Some(ProxyErrorKind::Rejected),
            "CONNECT {code} should be Rejected"
        );
        assert!(err.is_temporary());
    }

    // Wrong-protocol port (immediate EOF & garbage bytes) for HTTP CONNECT and SOCKS5.
    for garbage in [None, Some(b"SSH-2.0-OpenSSH_9.0\r\n".as_slice())] {
        let broken = spawn_broken_server(garbage).await;

        let http_cfg = ProxyConfig::http(broken.to_string());
        let (op, _) = op_for(&https_endpoint, &http_cfg, Some(&ca_pem));
        let err = op.read("/file").await.unwrap_err();
        assert_eq!(
            proxy_error(&err).map(ProxyError::kind),
            Some(ProxyErrorKind::Rejected)
        );
        assert!(err.is_temporary());

        let socks_cfg = ProxyConfig::socks5(broken.to_string());
        let (op, _) = op_for(&https_endpoint, &socks_cfg, Some(&ca_pem));
        let err = op.read("/file").await.unwrap_err();
        assert_eq!(
            proxy_error(&err).map(ProxyError::kind),
            Some(ProxyErrorKind::Rejected)
        );
        assert!(err.is_temporary());
    }

    // SOCKS5 command failure statuses (0x01 general, 0x02 not allowed, 0x04 host unreachable, 0x05 refused).
    for rep in [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08] {
        let proxy = spawn_socks5(Socks5Mode::ReplyStatus(rep)).await;
        let cfg = ProxyConfig::socks5(proxy.addr.to_string());
        let (op, _) = op_for(&https_endpoint, &cfg, Some(&ca_pem));
        let err = op.read("/file").await.unwrap_err();
        assert_eq!(
            proxy_error(&err).map(ProxyError::kind),
            Some(ProxyErrorKind::Rejected),
            "SOCKS5 REP {rep:#04x} should be Rejected"
        );
        assert!(err.is_temporary());
    }
}

// ---------------------------------------------------------------------------
// Must NOT misclassify as proxy error
// ---------------------------------------------------------------------------

#[tokio::test]
async fn does_not_misclassify_origin_tls_errors() {
    // Origin uses an ephemeral CA that is NOT added to the client.
    let (origin, _untrusted_origin_ca) = spawn_https_origin(OriginBehavior::Ok).await;
    let http_proxy = spawn_http_proxy(HttpProxyMode::Allow).await;
    let socks_proxy = spawn_socks5(Socks5Mode::Allow).await;
    let endpoint = format!("https://{}", origin.addr);

    let (op, _) = op_for(
        &endpoint,
        &ProxyConfig::http(http_proxy.addr.to_string()),
        None,
    );
    let err = op.read("/file").await.unwrap_err();
    assert!(
        proxy_error(&err).is_none(),
        "origin TLS error over HTTP proxy must not be tagged: {err:?}"
    );
    assert_eq!(http_proxy.served.load(Ordering::SeqCst), 1);

    let (op, _) = op_for(
        &endpoint,
        &ProxyConfig::socks5(socks_proxy.addr.to_string()),
        None,
    );
    let err = op.read("/file").await.unwrap_err();
    assert!(
        proxy_error(&err).is_none(),
        "origin TLS error over SOCKS5 proxy must not be tagged: {err:?}"
    );
    assert_eq!(socks_proxy.served.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn does_not_misclassify_origin_http_status_errors_or_407_outside_http_proxy() {
    let http_proxy = spawn_http_proxy(HttpProxyMode::Allow).await;
    let socks_proxy = spawn_socks5(Socks5Mode::Allow).await;

    // Origin 403 / 404 / 502 through working HTTP proxy -> NOT tagged.
    for (code, reason) in [(403, "Forbidden"), (404, "Not Found"), (502, "Bad Gateway")] {
        let origin = spawn_http_origin(OriginBehavior::Status(code, reason)).await;
        let cfg = ProxyConfig::http(http_proxy.addr.to_string());
        let (op, _) = op_for(&format!("http://{}", origin.addr), &cfg, None);
        let err = op.read("/file").await.unwrap_err();
        assert!(
            proxy_error(&err).is_none(),
            "origin HTTP {code} must not be tagged"
        );
    }

    // Origin 407 through SOCKS5 proxy -> NOT tagged (SOCKS5 never sends HTTP 407).
    let origin_407 =
        spawn_http_origin(OriginBehavior::Status(407, "Proxy Authentication Required")).await;
    let socks_cfg = ProxyConfig::socks5(socks_proxy.addr.to_string());
    let (op, _) = op_for(&format!("http://{}", origin_407.addr), &socks_cfg, None);
    let err = op.read("/file").await.unwrap_err();
    assert!(
        proxy_error(&err).is_none(),
        "origin HTTP 407 over SOCKS5 must not be tagged"
    );

    // Origin 407 inside HTTPS tunnel over HTTP proxy -> NOT tagged (proxy 407 happens on CONNECT).
    let (https_origin_407, ca_pem) =
        spawn_https_origin(OriginBehavior::Status(407, "Proxy Authentication Required")).await;
    let http_cfg = ProxyConfig::http(http_proxy.addr.to_string());
    let (op, _) = op_for(
        &format!("https://{}", https_origin_407.addr),
        &http_cfg,
        Some(&ca_pem),
    );
    let err = op.read("/file").await.unwrap_err();
    assert!(
        proxy_error(&err).is_none(),
        "origin HTTP 407 over HTTPS tunnel must not be tagged"
    );

    // Origin 407 and dead origin bypassed by `no_proxy` -> NOT tagged.
    let dead_proxy = dead_address();
    let bypassed_cfg = ProxyConfig::http(dead_proxy.addr.to_string()).no_proxy("127.0.0.1");
    let (op, _) = op_for(&format!("http://{}", origin_407.addr), &bypassed_cfg, None);
    let err = op.read("/file").await.unwrap_err();
    assert!(
        proxy_error(&err).is_none(),
        "origin HTTP 407 on bypassed host must not be tagged"
    );

    let dead_origin = dead_address();
    let (op, _) = op_for(&format!("http://{}", dead_origin.addr), &bypassed_cfg, None);
    let err = op.read("/file").await.unwrap_err();
    assert!(
        proxy_error(&err).is_none(),
        "unreachable bypassed origin must not be tagged"
    );
}

#[tokio::test]
async fn does_not_misclassify_mid_transfer_disconnect_or_post_connect_timeout() {
    let http_proxy = spawn_http_proxy(HttpProxyMode::Allow).await;
    let socks_proxy = spawn_socks5(Socks5Mode::Allow).await;

    // 1. Mid-transfer disconnect during response body stream -> NOT tagged, stays temporary.
    let truncated_http = spawn_http_origin(OriginBehavior::TruncatedBody).await;
    let (truncated_https, ca_pem) = spawn_https_origin(OriginBehavior::TruncatedBody).await;

    let (op, _) = op_for(
        &format!("http://{}", truncated_http.addr),
        &ProxyConfig::http(http_proxy.addr.to_string()),
        None,
    );
    let err = op.read("/file").await.unwrap_err();
    assert!(proxy_error(&err).is_none());
    assert!(err.is_temporary());

    let (op, _) = op_for(
        &format!("https://{}", truncated_https.addr),
        &ProxyConfig::socks5(socks_proxy.addr.to_string()),
        Some(&ca_pem),
    );
    let err = op.read("/file").await.unwrap_err();
    assert!(proxy_error(&err).is_none());
    assert!(err.is_temporary());

    // 2. Overall request timeout after connection succeeds -> NOT tagged.
    let slow_origin = spawn_http_origin(OriginBehavior::SlowResponse(Duration::from_secs(2))).await;
    let cfg = ProxyConfig::http(http_proxy.addr.to_string()).timeout(Duration::from_millis(150));
    let (op, _) = op_for(&format!("http://{}", slow_origin.addr), &cfg, None);
    let err = op.read("/file").await.unwrap_err();
    assert!(
        proxy_error(&err).is_none(),
        "post-connect response timeout must not be tagged: {err:?}"
    );
    assert_eq!(slow_origin.connections.load(Ordering::SeqCst), 1);

    // 3. Local DNS failure on origin under `socks5://` (`remote_dns(false)`) -> NOT tagged.
    let local_dns_cfg = ProxyConfig::socks5(socks_proxy.addr.to_string()).remote_dns(false);
    let (op, _) = op_for("http://nonexistent.invalid", &local_dns_cfg, None);
    let err = op.read("/file").await.unwrap_err();
    assert!(
        proxy_error(&err).is_none(),
        "local DNS failure for origin under socks5:// must not be tagged: {err:?}"
    );
}
