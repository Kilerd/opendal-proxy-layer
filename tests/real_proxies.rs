//! Integration tests against real proxy daemons (`apache2` `mod_proxy`,
//! `squid`, and `dante`).
//!
//! All tests are `#[ignore]` so `cargo test` stays hermetic and fast. Run them
//! via `scripts/run-real-proxy-tests.sh` (or in CI with
//! `cargo test --test real_proxies -- --include-ignored`). Once enabled,
//! missing env vars or unreachable daemons panic rather than skipping.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64::Engine;
use opendal::{services, ErrorKind, Operator};
use opendal_proxy_layer::{proxy_error, ProxyConfig, ProxyError, ProxyErrorKind, ProxyLayer};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::PrivateKeyDer;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

const DIRECT_LOCAL_IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const PROXY_OUTGOING_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
const BLOCKED_TARGET_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 99);
const TEST_BUCKET: &str = "test-bucket";
const LARGE_OBJECT_BYTES: usize = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Environment, log, and secret-leak helpers
// ---------------------------------------------------------------------------

fn require_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        panic!("required env var {name} is not set; run via scripts/run-real-proxy-tests.sh")
    })
}

fn read_pem_cert(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|err| panic!("failed to read cert {path}: {err}"))
}

async fn assert_log_contains(log_path: &str, needle: &str) {
    assert_log_line_matches(log_path, needle, |line| line.contains(needle)).await;
}

async fn assert_log_line_matches(log_path: &str, desc: &str, pred: impl Fn(&str) -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if std::fs::read_to_string(log_path).is_ok_and(|s| s.lines().any(&pred)) {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            let full = std::fs::read_to_string(log_path)
                .unwrap_or_else(|err| format!("<unreadable: {err}>"));
            let relevant = full
                .lines()
                .filter(|l| {
                    l.contains("DENIED")
                        || l.contains("/403")
                        || l.contains(" 403 ")
                        || l.contains("127.0.0.99")
                })
                .collect::<Vec<_>>()
                .join("\n");
            let mut tail_lines: Vec<&str> = full.lines().rev().take(20).collect();
            tail_lines.reverse();
            let tail = tail_lines.join("\n");
            panic!(
                "expected {log_path} line matching {desc:?}\n\
                 relevant (DENIED/403/127.0.0.99) lines:\n{relevant}\n\
                 last 20 lines:\n{tail}"
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn assert_log_not_contains(log_path: &str, needle: &str) {
    let contents = std::fs::read_to_string(log_path)
        .unwrap_or_else(|err| panic!("failed to read proxy log {log_path}: {err}"));
    assert!(
        !contents.contains(needle),
        "proxy log {log_path} unexpectedly recorded bypassed token {needle:?}"
    );
}

fn assert_no_secrets(
    creds: &[(&str, &str)],
    err: &opendal::Error,
    cfg: &ProxyConfig,
    layer: &ProxyLayer,
) {
    let pe = proxy_error(err)
        .map(|e| format!("{e} / {e:?}"))
        .unwrap_or_default();
    let texts = [
        format!("{err}"),
        format!("{err:?}"),
        format!("{cfg:?}"),
        format!("{layer:?}"),
        pe,
    ];
    for (user, pass) in creds {
        assert!(!pass.is_empty());
        let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        for secret in [*pass, b64.as_str()] {
            for text in &texts {
                assert!(
                    !text.contains(secret),
                    "credential leaked in output: {text}"
                );
            }
        }
    }
}

fn generate_payload(len: usize, seed: u8) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15 ^ u64::from(seed);
    for chunk in buf.chunks_mut(8) {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        chunk.copy_from_slice(&state.to_le_bytes()[..chunk.len()]);
    }
    buf
}

// ---------------------------------------------------------------------------
// Dead address, stalled TLS listener, and ephemeral TLS cert helpers
// ---------------------------------------------------------------------------

struct DeadAddress {
    addr: SocketAddr,
    _client: TcpStream,
    _server: TcpStream,
}

async fn dead_address() -> DeadAddress {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(server_addr), listener.accept());
    let (client, (server, _)) = (client.unwrap(), server.unwrap());
    DeadAddress {
        addr: client.local_addr().unwrap(),
        _client: client,
        _server: server,
    }
}

async fn spawn_stalled_tls_origin() -> SocketAddr {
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

fn generate_test_tls(san_ip: Ipv4Addr) -> (Arc<ServerConfig>, Vec<u8>) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "RealProxyOriginCA");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut srv = CertificateParams::default();
    srv.subject_alt_names = vec![
        SanType::IpAddress(IpAddr::V4(san_ip)),
        SanType::DnsName("localhost".try_into().unwrap()),
    ];
    srv.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    srv.not_before = (SystemTime::now() - Duration::from_secs(3600)).into();
    srv.not_after = (SystemTime::now() + Duration::from_secs(86400)).into();
    let srv_key = KeyPair::generate().unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let srv_cert = srv.signed_by(&srv_key, &issuer).unwrap();

    let cfg = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![srv_cert.der().clone()],
            PrivateKeyDer::Pkcs8(srv_key.serialize_der().into()),
        )
        .unwrap();
    (Arc::new(cfg), ca_cert.pem().into_bytes())
}

// ---------------------------------------------------------------------------
// Minimal in-process S3-compatible mock origin (HTTP & HTTPS)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    target: String,
    peer_ip: IpAddr,
}

struct S3MockOrigin {
    addr: SocketAddr,
    ca_pem: Option<Vec<u8>>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl S3MockOrigin {
    fn endpoint(&self) -> String {
        let scheme = if self.ca_pem.is_some() {
            "https"
        } else {
            "http"
        };
        format!("{scheme}://{}", self.addr)
    }

    fn ca_bytes(&self) -> Option<&[u8]> {
        self.ca_pem.as_deref()
    }

    fn take_requests(&self) -> Vec<RecordedRequest> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

async fn spawn_s3_origin(bind_ip: Ipv4Addr, tls: bool) -> S3MockOrigin {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(bind_ip), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let reqs = requests.clone();
    let (acceptor, ca_pem) = if tls {
        let (cfg, pem) = generate_test_tls(bind_ip);
        (Some(TlsAcceptor::from(cfg)), Some(pem))
    } else {
        (None, None)
    };

    tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let (objects, reqs, acceptor) = (objects.clone(), reqs.clone(), acceptor.clone());
            tokio::spawn(async move {
                match acceptor {
                    Some(acc) => {
                        if let Ok(tls_stream) = acc.accept(stream).await {
                            serve_s3_connection(tls_stream, peer.ip(), objects, reqs).await;
                        }
                    }
                    None => serve_s3_connection(stream, peer.ip(), objects, reqs).await,
                }
            });
        }
    });
    S3MockOrigin {
        addr,
        ca_pem,
        requests,
    }
}

async fn read_until<S: AsyncRead + Unpin>(
    stream: &mut S,
    leftover: &mut Vec<u8>,
    delim: &[u8],
) -> Option<String> {
    let mut buf = [0u8; 4096];
    loop {
        if let Some(pos) = leftover.windows(delim.len()).position(|w| w == delim) {
            let text = String::from_utf8_lossy(&leftover[..pos]).to_string();
            leftover.drain(..pos + delim.len());
            return Some(text);
        }
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        leftover.extend_from_slice(&buf[..n]);
    }
}

async fn read_exact_buffered<S: AsyncRead + Unpin>(
    stream: &mut S,
    leftover: &mut Vec<u8>,
    len: usize,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    let take = len.min(leftover.len());
    out.extend_from_slice(&leftover[..take]);
    leftover.drain(..take);
    if out.len() < len {
        let start = out.len();
        out.resize(len, 0);
        stream.read_exact(&mut out[start..]).await.ok()?;
    }
    Some(out)
}

async fn read_chunked_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    leftover: &mut Vec<u8>,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line = read_until(stream, leftover, b"\r\n").await?;
        let size = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            while !read_until(stream, leftover, b"\r\n").await?.is_empty() {}
            return Some(out);
        }
        out.extend_from_slice(&read_exact_buffered(stream, leftover, size).await?);
        if read_exact_buffered(stream, leftover, 2).await? != b"\r\n" {
            return None;
        }
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Some(val) = std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                out.push(val);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

struct ParsedRequest {
    method: String,
    target: String,
    range: Option<String>,
    close: bool,
    body: Vec<u8>,
}

async fn read_http_request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    leftover: &mut Vec<u8>,
) -> Option<ParsedRequest> {
    let head = read_until(stream, leftover, b"\r\n\r\n").await?;
    let mut lines = head.split("\r\n");
    let mut parts = lines.next()?.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();

    let (mut content_len, mut chunked, mut expect_100, mut close) = (0usize, false, false, false);
    let mut range = None;
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = v.trim();
        if k.eq_ignore_ascii_case("content-length") {
            content_len = v.parse().unwrap_or(0);
        } else if k.eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        } else if k.eq_ignore_ascii_case("expect") && v.eq_ignore_ascii_case("100-continue") {
            expect_100 = true;
        } else if k.eq_ignore_ascii_case("range") {
            range = Some(v.to_string());
        } else if k.eq_ignore_ascii_case("connection") && v.eq_ignore_ascii_case("close") {
            close = true;
        }
    }
    if expect_100
        && stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .is_err()
    {
        return None;
    }
    let body = if chunked {
        read_chunked_body(stream, leftover).await?
    } else if content_len > 0 {
        read_exact_buffered(stream, leftover, content_len).await?
    } else {
        Vec::new()
    };
    Some(ParsedRequest {
        method,
        target,
        range,
        close,
        body,
    })
}

async fn write_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
    headers: &str,
    body: &[u8],
    close: bool,
) -> bool {
    let conn = if close { "close" } else { "keep-alive" };
    let head = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: {conn}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.is_ok()
        && (body.is_empty() || stream.write_all(body).await.is_ok())
        && stream.flush().await.is_ok()
}

fn build_list_xml(objects: &BTreeMap<String, Vec<u8>>, prefix: &str) -> String {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let entries: Vec<_> = objects
        .iter()
        .filter(|(k, _)| k.starts_with(prefix))
        .map(|(k, v)| (k.as_str(), v.len()))
        .collect();
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Name>{TEST_BUCKET}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount>\
         <IsTruncated>false</IsTruncated>",
        esc(prefix),
        entries.len()
    );
    for (k, size) in entries {
        xml.push_str(&format!(
            "<Contents><Key>{}</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified>\
             <Size>{size}</Size><ETag>\"len-{size}\"</ETag></Contents>",
            esc(k)
        ));
    }
    xml.push_str("</ListBucketResult>");
    xml
}

async fn serve_get_bytes<S: AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
    range: Option<&str>,
    close: bool,
) -> bool {
    let total = bytes.len();
    if let Some(spec) = range.and_then(|r| r.strip_prefix("bytes=")) {
        let (s_str, e_str) = spec.split_once('-').unwrap_or(("0", ""));
        let start = s_str.parse::<usize>().unwrap_or(0);
        let end = if e_str.is_empty() {
            total.saturating_sub(1)
        } else {
            e_str.parse::<usize>().unwrap_or(total - 1).min(total - 1)
        };
        let slice = if start <= end && start < total {
            &bytes[start..=end]
        } else {
            &[]
        };
        let hdrs =
            format!("ETag: \"len-{total}\"\r\nContent-Range: bytes {start}-{end}/{total}\r\n");
        write_response(stream, "206 Partial Content", &hdrs, slice, close).await
    } else {
        write_response(
            stream,
            "200 OK",
            &format!("ETag: \"len-{total}\"\r\n"),
            bytes,
            close,
        )
        .await
    }
}

async fn serve_s3_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer_ip: IpAddr,
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
) {
    let mut leftover = Vec::new();
    while let Some(req) = read_http_request(&mut stream, &mut leftover).await {
        requests.lock().unwrap().push(RecordedRequest {
            method: req.method.clone(),
            target: req.target.clone(),
            peer_ip,
        });
        let (raw_path, query) = req.target.split_once('?').unwrap_or((&req.target, ""));
        let decoded = percent_decode(raw_path);
        let key_opt = decoded
            .trim_start_matches('/')
            .strip_prefix(TEST_BUCKET)
            .map(|r| r.trim_start_matches('/'));
        let c = req.close;

        let ok = match (req.method.as_str(), key_opt) {
            ("PUT", Some(key)) if !key.is_empty() => {
                let len = req.body.len();
                objects.lock().unwrap().insert(key.to_string(), req.body);
                write_response(
                    &mut stream,
                    "200 OK",
                    &format!("ETag: \"len-{len}\"\r\n"),
                    &[],
                    c,
                )
                .await
            }
            ("GET", Some("")) => {
                let prefix = query
                    .split('&')
                    .find_map(|p| {
                        p.split_once('=')
                            .filter(|(k, _)| *k == "prefix")
                            .map(|(_, v)| percent_decode(v))
                    })
                    .unwrap_or_default();
                let xml = build_list_xml(&objects.lock().unwrap(), &prefix);
                write_response(
                    &mut stream,
                    "200 OK",
                    "Content-Type: application/xml\r\n",
                    xml.as_bytes(),
                    c,
                )
                .await
            }
            ("GET", Some(key)) => {
                let found = objects.lock().unwrap().get(key).cloned();
                match found {
                    Some(bytes) => {
                        serve_get_bytes(&mut stream, &bytes, req.range.as_deref(), c).await
                    }
                    None => {
                        write_response(
                            &mut stream,
                            "404 Not Found",
                            "Content-Type: application/xml\r\n",
                            b"<Error><Code>NoSuchKey</Code></Error>",
                            c,
                        )
                        .await
                    }
                }
            }
            ("HEAD", Some(key)) => {
                let size = objects.lock().unwrap().get(key).map(Vec::len);
                match size {
                    Some(n) => {
                        write_response(
                            &mut stream,
                            "200 OK",
                            &format!("ETag: \"len-{n}\"\r\n"),
                            &[],
                            c,
                        )
                        .await
                    }
                    None => write_response(&mut stream, "404 Not Found", "", &[], c).await,
                }
            }
            ("GET", None) => write_response(&mut stream, "200 OK", "", b"reachable", c).await,
            _ => write_response(&mut stream, "405 Method Not Allowed", "", &[], c).await,
        };
        if !ok || c {
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// Shared operator builders, CRUD/transfer runners, and error matchers
// ---------------------------------------------------------------------------

fn build_layer(cfg: &ProxyConfig, ca_pems: &[&[u8]]) -> ProxyLayer {
    let mut builder = reqwest::Client::builder();
    for pem in ca_pems {
        builder = builder.add_root_certificate(reqwest::Certificate::from_pem(pem).unwrap());
    }
    cfg.build_layer_with(builder).unwrap()
}

fn s3_op(endpoint: &str, cfg: &ProxyConfig, ca_pems: &[&[u8]]) -> Operator {
    Operator::new(
        services::S3::default()
            .endpoint(endpoint)
            .bucket(TEST_BUCKET)
            .region("us-east-1")
            .access_key_id("test-access-key")
            .secret_access_key("test-secret-key")
            .disable_config_load(),
    )
    .unwrap()
    .layer(build_layer(cfg, ca_pems))
}

fn http_op(endpoint: &str, cfg: &ProxyConfig, ca_pems: &[&[u8]]) -> (Operator, ProxyLayer) {
    let layer = build_layer(cfg, ca_pems);
    let op = Operator::new(services::Http::default().endpoint(endpoint))
        .unwrap()
        .layer(layer.clone());
    (op, layer)
}

fn direct_http_op(endpoint: &str, ca_pem: Option<&[u8]>) -> Operator {
    let mut builder = reqwest::Client::builder().no_proxy();
    if let Some(pem) = ca_pem {
        builder = builder.add_root_certificate(reqwest::Certificate::from_pem(pem).unwrap());
    }
    let transport = opendal::HttpTransporter::new(
        opendal_http_transport_reqwest::ReqwestTransport::new(builder.build().unwrap()),
    );
    Operator::new(services::Http::default().endpoint(endpoint))
        .unwrap()
        .layer(ProxyLayer::new(transport))
}

async fn check_s3_crud(
    origin: &S3MockOrigin,
    cfg: &ProxyConfig,
    extra_cas: &[&[u8]],
    prefix: &str,
    expected_ip: IpAddr,
    log_check: Option<(&str, &str)>,
) {
    let _ = origin.take_requests();
    let mut cas = extra_cas.to_vec();
    if let Some(ca) = origin.ca_bytes() {
        cas.push(ca);
    }
    let op = s3_op(&origin.endpoint(), cfg, &cas);
    let (ka, kb) = (format!("{prefix}/alpha.txt"), format!("{prefix}/beta.txt"));
    let (ba, bb) = (
        format!("payload-alpha-{prefix}"),
        format!("payload-beta-{prefix}"),
    );

    op.write(&ka, ba.clone()).await.unwrap();
    op.write(&kb, bb.clone()).await.unwrap();
    assert_eq!(op.read(&ka).await.unwrap().to_bytes(), ba);
    assert_eq!(op.read(&kb).await.unwrap().to_bytes(), bb);

    let mut listed: Vec<String> = op
        .list(&format!("{prefix}/"))
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.path().to_string())
        .filter(|p| !p.ends_with('/'))
        .collect();
    listed.sort();
    assert_eq!(listed, vec![ka, kb]);
    // Close pooled CONNECT tunnels so Apache/Squid flush tunnel access logs.
    drop(op);

    let seen = origin.take_requests();
    assert!(
        seen.len() >= 5,
        "expected >= 5 S3 requests, got {}",
        seen.len()
    );
    for req in &seen {
        assert_eq!(
            req.peer_ip, expected_ip,
            "wrong peer IP for {} {}",
            req.method, req.target
        );
    }
    if let Some((log_path, needle)) = log_check {
        assert_log_contains(log_path, needle).await;
    }
}

async fn check_64mib(
    origin: &S3MockOrigin,
    cfg: &ProxyConfig,
    extra_cas: &[&[u8]],
    key: &str,
    seed: u8,
) {
    let _ = origin.take_requests();
    let mut cas = extra_cas.to_vec();
    if let Some(ca) = origin.ca_bytes() {
        cas.push(ca);
    }
    let op = s3_op(&origin.endpoint(), cfg, &cas);
    let expected = generate_payload(LARGE_OBJECT_BYTES, seed);
    op.write(key, expected.clone()).await.unwrap();
    let downloaded = op.read(key).await.unwrap().to_bytes();
    assert_eq!(downloaded.len(), LARGE_OBJECT_BYTES);
    assert!(
        downloaded.as_ref() == expected.as_slice(),
        "64 MiB byte mismatch for {key}"
    );

    let seen = origin.take_requests();
    assert!(seen.len() >= 2, "expected PUT + GET, got {}", seen.len());
    for req in &seen {
        assert_eq!(req.peer_ip, PROXY_OUTGOING_IP);
    }
}

struct ErrChecker<'a> {
    creds: &'a [(&'a str, &'a str)],
}

impl ErrChecker<'_> {
    async fn kind(&self, ep: &str, cfg: &ProxyConfig, cas: &[&[u8]], expected: ProxyErrorKind) {
        let (op, layer) = http_op(ep, cfg, cas);
        let err = op.read("/probe").await.unwrap_err();
        assert_eq!(
            proxy_error(&err).map(ProxyError::kind),
            Some(expected),
            "on {ep}: {err:?}"
        );
        match expected {
            ProxyErrorKind::AuthFailed => {
                assert!(err.is_permanent(), "AuthFailed must be permanent: {err:?}")
            }
            ProxyErrorKind::Unreachable | ProxyErrorKind::TimedOut => {
                assert!(
                    err.is_temporary(),
                    "{expected:?} must be temporary: {err:?}"
                );
            }
            _ => {}
        }
        assert_no_secrets(self.creds, &err, cfg, &layer);
    }

    async fn untagged_status(
        &self,
        ep: &str,
        cfg: &ProxyConfig,
        statuses: &[&str],
        kind: Option<ErrorKind>,
    ) {
        let (op, layer) = http_op(ep, cfg, &[]);
        let err = op.read("/probe").await.unwrap_err();
        assert!(
            proxy_error(&err).is_none(),
            "plaintext HTTP on {ep} must stay untagged: {err:?}"
        );
        if let Some(k) = kind {
            assert_eq!(err.kind(), k, "unexpected ErrorKind on {ep}: {err:?}");
        }
        let debug = format!("{err:?}");
        assert!(
            statuses
                .iter()
                .any(|s| debug.contains(&format!("status: {s},"))),
            "expected HTTP status {statuses:?} in {debug}"
        );
        assert_no_secrets(self.creds, &err, cfg, &layer);
    }
}

/// Spawn live HTTP & HTTPS origins on `127.0.0.99` and assert they are directly
/// reachable without a proxy, so rule-block assertions fail if rules are removed.
async fn spawn_verified_blocked_origins() -> (S3MockOrigin, S3MockOrigin) {
    let (http_b, https_b) = (
        spawn_s3_origin(BLOCKED_TARGET_IP, false).await,
        spawn_s3_origin(BLOCKED_TARGET_IP, true).await,
    );
    assert_eq!(
        direct_http_op(&http_b.endpoint(), None)
            .read("/probe")
            .await
            .unwrap()
            .to_bytes(),
        "reachable"
    );
    assert_eq!(
        direct_http_op(&https_b.endpoint(), https_b.ca_bytes())
            .read("/probe")
            .await
            .unwrap()
            .to_bytes(),
        "reachable"
    );
    let _ = (http_b.take_requests(), https_b.take_requests());
    (http_b, https_b)
}

#[derive(Clone, Copy)]
enum HttpProxyLogKind {
    Squid,
    Apache,
}

struct HttpProxyErrCtx<'a> {
    open_cfg: &'a ProxyConfig,
    proxy_log: &'a str,
    log_kind: HttpProxyLogKind,
    user: &'a str,
    wrong_pass: &'a str,
    http_ep: &'a str,
    https_ep: &'a str,
    origin_ca: &'a [u8],
}

async fn verify_http_proxy_common_errors(ctx: &HttpProxyErrCtx<'_>, chk: &ErrChecker<'_>) {
    let (dead_proxy, dead_target) = (dead_address().await, dead_address().await);
    let (blocked_http, blocked_https) = spawn_verified_blocked_origins().await;

    // 1. Proxy not running -> Unreachable.
    let cfg_dead =
        ProxyConfig::http(dead_proxy.addr.to_string()).with_auth(ctx.user, ctx.wrong_pass);
    chk.kind(ctx.http_ep, &cfg_dead, &[], ProxyErrorKind::Unreachable)
        .await;
    chk.kind(
        ctx.https_ep,
        &cfg_dead,
        &[ctx.origin_ca],
        ProxyErrorKind::Unreachable,
    )
    .await;

    // 2. Rule-blocked live target (`127.0.0.99`) -> Rejected on HTTPS, untagged 403 on plaintext, 0 hits.
    let b_ca = blocked_https.ca_bytes().unwrap();
    chk.kind(
        &blocked_https.endpoint(),
        ctx.open_cfg,
        &[b_ca],
        ProxyErrorKind::Rejected,
    )
    .await;
    assert!(
        blocked_https.take_requests().is_empty(),
        "blocked HTTPS origin received a request"
    );
    match ctx.log_kind {
        HttpProxyLogKind::Squid => {
            let connect_target = format!("CONNECT {} ", blocked_https.addr);
            assert_log_line_matches(
                ctx.proxy_log,
                &format!("TCP_DENIED*/403 + {connect_target}"),
                |line| {
                    line.contains(&connect_target)
                        && line
                            .split_whitespace()
                            .any(|tok| tok.starts_with("TCP_DENIED") && tok.ends_with("/403"))
                },
            )
            .await;
        }
        HttpProxyLogKind::Apache => {
            let expected = format!("\"CONNECT {} HTTP/1.1\" 403 ", blocked_https.addr);
            assert_log_contains(ctx.proxy_log, &expected).await;
        }
    }

    chk.untagged_status(
        &blocked_http.endpoint(),
        ctx.open_cfg,
        &["403"],
        Some(ErrorKind::PermissionDenied),
    )
    .await;
    assert!(
        blocked_http.take_requests().is_empty(),
        "blocked HTTP origin received a request"
    );

    // 3. Unreachable target (dead port) -> Rejected on HTTPS, untagged 502/503 on plaintext.
    chk.kind(
        &format!("https://{}", dead_target.addr),
        ctx.open_cfg,
        &[],
        ProxyErrorKind::Rejected,
    )
    .await;
    chk.untagged_status(
        &format!("http://{}", dead_target.addr),
        ctx.open_cfg,
        &["502", "503"],
        None,
    )
    .await;

    // 4. Connect timeout on stalled TLS origin -> TimedOut.
    let stalled = spawn_stalled_tls_origin().await;
    let timeout_cfg = ctx
        .open_cfg
        .clone()
        .connect_timeout(Duration::from_millis(250));
    chk.kind(
        &format!("https://{stalled}"),
        &timeout_cfg,
        &[],
        ProxyErrorKind::TimedOut,
    )
    .await;
}

// ---------------------------------------------------------------------------
// 1. Squid (HTTP open/auth, HTTPS open/auth, CRUD + 64 MiB)
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires real proxy daemons; run via scripts/run-real-proxy-tests.sh"]
async fn squid_http_and_https_proxy_read_write_list_and_64mib_transfer() {
    let squid_http = require_env("REAL_PROXY_SQUID_HTTP");
    let squid_auth_http = require_env("REAL_PROXY_SQUID_AUTH_HTTP");
    let squid_https = require_env("REAL_PROXY_SQUID_HTTPS");
    let squid_auth_https = require_env("REAL_PROXY_SQUID_AUTH_HTTPS");
    let (user, pass) = (
        require_env("REAL_PROXY_SQUID_USER"),
        require_env("REAL_PROXY_SQUID_PASS"),
    );
    let squid_ca = read_pem_cert(&require_env("REAL_PROXY_SQUID_CA_CERT"));
    let squid_log = require_env("REAL_PROXY_SQUID_LOG");
    assert!(Path::new(&squid_log).exists(), "squid log must exist");

    let http_o = spawn_s3_origin(Ipv4Addr::LOCALHOST, false).await;
    let https_o = spawn_s3_origin(Ipv4Addr::LOCALHOST, true).await;
    let connect_needle = format!("CONNECT {}", https_o.addr);
    let sq_cas = [squid_ca.as_slice()];

    let cfg_http = ProxyConfig::http(&squid_http);
    let cfg_auth_http = ProxyConfig::http(&squid_auth_http).with_auth(&user, &pass);
    let cfg_https = ProxyConfig::https(&squid_https);
    let cfg_auth_https = ProxyConfig::https(&squid_auth_https).with_auth(&user, &pass);

    type CrudEntry<'a> = (
        &'a S3MockOrigin,
        &'a ProxyConfig,
        &'a [&'a [u8]],
        &'a str,
        Option<&'a str>,
    );
    let matrix: [CrudEntry<'_>; 8] = [
        (
            &http_o,
            &cfg_http,
            &[],
            "squid-http-plain",
            Some("squid-http-plain/alpha.txt"),
        ),
        (
            &https_o,
            &cfg_http,
            &[],
            "squid-http-tls",
            Some(&connect_needle),
        ),
        (
            &http_o,
            &cfg_auth_http,
            &[],
            "squid-auth-http-plain",
            Some("squid-auth-http-plain/alpha.txt"),
        ),
        (&https_o, &cfg_auth_http, &[], "squid-auth-http-tls", None),
        (
            &http_o,
            &cfg_https,
            &sq_cas,
            "squid-https-plain",
            Some("squid-https-plain/alpha.txt"),
        ),
        (&https_o, &cfg_https, &sq_cas, "squid-https-tls", None),
        (
            &http_o,
            &cfg_auth_https,
            &sq_cas,
            "squid-auth-https-plain",
            Some("squid-auth-https-plain/alpha.txt"),
        ),
        (
            &https_o,
            &cfg_auth_https,
            &sq_cas,
            "squid-auth-https-tls",
            None,
        ),
    ];
    for (origin, cfg, cas, prefix, needle) in matrix {
        check_s3_crud(
            origin,
            cfg,
            cas,
            prefix,
            PROXY_OUTGOING_IP,
            needle.map(|n| (squid_log.as_str(), n)),
        )
        .await;
    }

    check_64mib(&http_o, &cfg_http, &[], "squid-64mib-http.bin", 1).await;
    check_64mib(
        &https_o,
        &cfg_auth_https,
        &sq_cas,
        "squid-64mib-https.bin",
        2,
    )
    .await;
}

// ---------------------------------------------------------------------------
// 2. Squid error classification & zero secret leaks
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires real proxy daemons; run via scripts/run-real-proxy-tests.sh"]
async fn squid_error_classification_and_no_secrets_leaked() {
    let squid_http = require_env("REAL_PROXY_SQUID_HTTP");
    let squid_auth_http = require_env("REAL_PROXY_SQUID_AUTH_HTTP");
    let squid_https = require_env("REAL_PROXY_SQUID_HTTPS");
    let squid_auth_https = require_env("REAL_PROXY_SQUID_AUTH_HTTPS");
    let (user, pass) = (
        require_env("REAL_PROXY_SQUID_USER"),
        require_env("REAL_PROXY_SQUID_PASS"),
    );
    let squid_ca = read_pem_cert(&require_env("REAL_PROXY_SQUID_CA_CERT"));
    let squid_log = require_env("REAL_PROXY_SQUID_LOG");

    let wrong = "wrong-squid-secret-777";
    let creds = [(user.as_str(), pass.as_str()), (user.as_str(), wrong)];
    let chk = ErrChecker { creds: &creds };

    let http_o = spawn_s3_origin(Ipv4Addr::LOCALHOST, false).await;
    let https_o = spawn_s3_origin(Ipv4Addr::LOCALHOST, true).await;
    let (http_ep, https_ep) = (http_o.endpoint(), https_o.endpoint());
    let origin_ca = https_o.ca_bytes().unwrap();

    let open_cfg = ProxyConfig::http(&squid_http);
    verify_http_proxy_common_errors(
        &HttpProxyErrCtx {
            open_cfg: &open_cfg,
            proxy_log: &squid_log,
            log_kind: HttpProxyLogKind::Squid,
            user: &user,
            wrong_pass: wrong,
            http_ep: &http_ep,
            https_ep: &https_ep,
            origin_ca,
        },
        &chk,
    )
    .await;

    // Untrusted `https://` Squid cert -> Unreachable.
    chk.kind(
        &http_ep,
        &ProxyConfig::https(&squid_https),
        &[],
        ProxyErrorKind::Unreachable,
    )
    .await;

    // Wrong / missing credentials across HTTP & HTTPS auth ports -> AuthFailed (permanent).
    let auth_cases = [
        (
            ProxyConfig::http(&squid_auth_http).with_auth(&user, wrong),
            &http_ep,
            vec![],
        ),
        (ProxyConfig::http(&squid_auth_http), &http_ep, vec![]),
        (
            ProxyConfig::http(&squid_auth_http).with_auth(&user, wrong),
            &https_ep,
            vec![origin_ca],
        ),
        (
            ProxyConfig::https(&squid_auth_https).with_auth(&user, wrong),
            &http_ep,
            vec![squid_ca.as_slice()],
        ),
        (
            ProxyConfig::https(&squid_auth_https).with_auth(&user, wrong),
            &https_ep,
            vec![squid_ca.as_slice(), origin_ca],
        ),
    ];
    for (cfg, ep, cas) in auth_cases {
        chk.kind(ep, &cfg, &cas, ProxyErrorKind::AuthFailed).await;
    }
}

// ---------------------------------------------------------------------------
// 3. Apache mod_proxy (open + ProxyMatch block, BasicAuth, CRUD + 64 MiB + errors)
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires real proxy daemons; run via scripts/run-real-proxy-tests.sh"]
async fn apache_mod_proxy_read_write_list_64mib_and_errors() {
    let (ap_open, ap_auth) = (
        require_env("REAL_PROXY_APACHE"),
        require_env("REAL_PROXY_APACHE_AUTH"),
    );
    let (user, pass) = (
        require_env("REAL_PROXY_APACHE_USER"),
        require_env("REAL_PROXY_APACHE_PASS"),
    );
    let ap_log = require_env("REAL_PROXY_APACHE_LOG");

    let wrong = "wrong-apache-secret-666";
    let creds = [(user.as_str(), pass.as_str()), (user.as_str(), wrong)];
    let chk = ErrChecker { creds: &creds };

    let http_o = spawn_s3_origin(Ipv4Addr::LOCALHOST, false).await;
    let https_o = spawn_s3_origin(Ipv4Addr::LOCALHOST, true).await;
    let (http_ep, https_ep) = (http_o.endpoint(), https_o.endpoint());
    let origin_ca = https_o.ca_bytes().unwrap();
    let connect_needle = format!("CONNECT {}", https_o.addr);

    let cfg_open = ProxyConfig::http(&ap_open);
    let cfg_auth = ProxyConfig::http(&ap_auth).with_auth(&user, &pass);
    for (origin, cfg, prefix, needle) in [
        (
            &http_o,
            &cfg_open,
            "apache-open-http",
            Some("apache-open-http/alpha.txt"),
        ),
        (
            &https_o,
            &cfg_open,
            "apache-open-https",
            Some(connect_needle.as_str()),
        ),
        (
            &http_o,
            &cfg_auth,
            "apache-auth-http",
            Some("apache-auth-http/alpha.txt"),
        ),
        (&https_o, &cfg_auth, "apache-auth-https", None),
    ] {
        check_s3_crud(
            origin,
            cfg,
            &[],
            prefix,
            PROXY_OUTGOING_IP,
            needle.map(|n| (ap_log.as_str(), n)),
        )
        .await;
    }
    check_64mib(&https_o, &cfg_auth, &[], "apache-64mib-https.bin", 4).await;

    verify_http_proxy_common_errors(
        &HttpProxyErrCtx {
            open_cfg: &cfg_open,
            proxy_log: &ap_log,
            log_kind: HttpProxyLogKind::Apache,
            user: &user,
            wrong_pass: wrong,
            http_ep: &http_ep,
            https_ep: &https_ep,
            origin_ca,
        },
        &chk,
    )
    .await;

    for cfg in [
        ProxyConfig::http(&ap_auth).with_auth(&user, wrong),
        ProxyConfig::http(&ap_auth),
    ] {
        chk.kind(&http_ep, &cfg, &[], ProxyErrorKind::AuthFailed)
            .await;
        chk.kind(&https_ep, &cfg, &[origin_ca], ProxyErrorKind::AuthFailed)
            .await;
    }
}

// ---------------------------------------------------------------------------
// 4. Dante SOCKS5 (open, CRUD + 64 MiB + errors; no system account required)
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires real proxy daemons; run via scripts/run-real-proxy-tests.sh"]
async fn dante_socks5_open_read_write_list_64mib_and_errors() {
    let (dante_open, dante_log) = (
        require_env("REAL_PROXY_DANTE"),
        require_env("REAL_PROXY_DANTE_LOG"),
    );
    let http_o = spawn_s3_origin(Ipv4Addr::LOCALHOST, false).await;
    let https_o = spawn_s3_origin(Ipv4Addr::LOCALHOST, true).await;
    let (blocked_http, blocked_https) = spawn_verified_blocked_origins().await;

    let cfg_open = ProxyConfig::socks5(&dante_open);
    let cfg_local = ProxyConfig::socks5(&dante_open).remote_dns(false);
    let http_port = format!("127.0.0.1.{}", http_o.addr.port());
    let https_port = format!("127.0.0.1.{}", https_o.addr.port());
    for (origin, cfg, prefix, needle) in [
        (
            &http_o,
            &cfg_open,
            "dante-open-http",
            Some(http_port.as_str()),
        ),
        (
            &https_o,
            &cfg_open,
            "dante-open-https",
            Some(https_port.as_str()),
        ),
        (&http_o, &cfg_local, "dante-localdns-http", None),
    ] {
        check_s3_crud(
            origin,
            cfg,
            &[],
            prefix,
            PROXY_OUTGOING_IP,
            needle.map(|n| (dante_log.as_str(), n)),
        )
        .await;
    }
    check_64mib(&https_o, &cfg_open, &[], "dante-64mib-open.bin", 3).await;

    let chk = ErrChecker { creds: &[] };
    let (dead_proxy, dead_target) = (dead_address().await, dead_address().await);
    chk.kind(
        &http_o.endpoint(),
        &ProxyConfig::socks5(dead_proxy.addr.to_string()),
        &[],
        ProxyErrorKind::Unreachable,
    )
    .await;

    // Rule-blocked live target (`127.0.0.99`) -> Rejected on HTTP & HTTPS, 0 origin hits.
    chk.kind(
        &blocked_http.endpoint(),
        &cfg_open,
        &[],
        ProxyErrorKind::Rejected,
    )
    .await;
    chk.kind(
        &blocked_https.endpoint(),
        &cfg_open,
        &[blocked_https.ca_bytes().unwrap()],
        ProxyErrorKind::Rejected,
    )
    .await;
    assert!(
        blocked_http.take_requests().is_empty(),
        "blocked HTTP origin received a request"
    );
    assert!(
        blocked_https.take_requests().is_empty(),
        "blocked HTTPS origin received a request"
    );

    // Unreachable target & connect timeout.
    chk.kind(
        &format!("http://{}", dead_target.addr),
        &cfg_open,
        &[],
        ProxyErrorKind::Rejected,
    )
    .await;
    chk.kind(
        &format!("https://{}", dead_target.addr),
        &cfg_open,
        &[],
        ProxyErrorKind::Rejected,
    )
    .await;
    let stalled = spawn_stalled_tls_origin().await;
    chk.kind(
        &format!("https://{stalled}"),
        &cfg_open.connect_timeout(Duration::from_millis(250)),
        &[],
        ProxyErrorKind::TimedOut,
    )
    .await;
}

// ---------------------------------------------------------------------------
// 5. Dante SOCKS5 username-auth (CI / explicit opt-in with ephemeral user)
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires real proxy daemons; run via scripts/run-real-proxy-tests.sh"]
async fn dante_socks5_auth_read_write_list_64mib_and_errors() {
    let dante_auth = require_env("REAL_PROXY_DANTE_AUTH");
    let (user, pass) = (
        require_env("REAL_PROXY_DANTE_USER"),
        require_env("REAL_PROXY_DANTE_PASS"),
    );
    let auth_log = require_env("REAL_PROXY_DANTE_AUTH_LOG");

    let wrong = "wrong-dante-secret-888";
    let creds = [(user.as_str(), pass.as_str()), (user.as_str(), wrong)];
    let chk = ErrChecker { creds: &creds };

    let http_o = spawn_s3_origin(Ipv4Addr::LOCALHOST, false).await;
    let https_o = spawn_s3_origin(Ipv4Addr::LOCALHOST, true).await;
    let origin_ca = https_o.ca_bytes().unwrap();

    let cfg_auth = ProxyConfig::socks5(&dante_auth).with_auth(&user, &pass);
    let log_needle = format!("username%{user}@");
    check_s3_crud(
        &http_o,
        &cfg_auth,
        &[],
        "dante-auth-http",
        PROXY_OUTGOING_IP,
        Some((&auth_log, &log_needle)),
    )
    .await;
    check_s3_crud(
        &https_o,
        &cfg_auth,
        &[],
        "dante-auth-https",
        PROXY_OUTGOING_IP,
        None,
    )
    .await;
    check_64mib(&https_o, &cfg_auth, &[], "dante-64mib-auth.bin", 5).await;

    for cfg in [
        ProxyConfig::socks5(&dante_auth).with_auth(&user, wrong),
        ProxyConfig::socks5(&dante_auth),
    ] {
        chk.kind(&http_o.endpoint(), &cfg, &[], ProxyErrorKind::AuthFailed)
            .await;
        chk.kind(
            &https_o.endpoint(),
            &cfg,
            &[origin_ca],
            ProxyErrorKind::AuthFailed,
        )
        .await;
    }
}

// ---------------------------------------------------------------------------
// 6. `no_proxy` exclusion list against real proxies
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires real proxy daemons; run via scripts/run-real-proxy-tests.sh"]
async fn real_proxies_no_proxy_bypasses_matching_and_proxies_non_matching() {
    let (ap_open, ap_log) = (
        require_env("REAL_PROXY_APACHE"),
        require_env("REAL_PROXY_APACHE_LOG"),
    );
    let (squid_http, squid_log) = (
        require_env("REAL_PROXY_SQUID_HTTP"),
        require_env("REAL_PROXY_SQUID_LOG"),
    );
    let dante_open = require_env("REAL_PROXY_DANTE");
    let origin = spawn_s3_origin(Ipv4Addr::LOCALHOST, false).await;

    for (name, base, log) in [
        ("apache", ProxyConfig::http(&ap_open), Some(ap_log.as_str())),
        (
            "squid",
            ProxyConfig::http(&squid_http),
            Some(squid_log.as_str()),
        ),
        ("dante", ProxyConfig::socks5(&dante_open), None),
    ] {
        let bypass_prefix = format!("noproxy-bypass-{name}-unique");
        check_s3_crud(
            &origin,
            &base.clone().no_proxy("127.0.0.1"),
            &[],
            &bypass_prefix,
            DIRECT_LOCAL_IP,
            None,
        )
        .await;
        if let Some(path) = log {
            assert_log_not_contains(path, &bypass_prefix);
        }
        let miss_prefix = format!("noproxy-miss-{name}-unique");
        let miss_needle = format!("{miss_prefix}/alpha.txt");
        check_s3_crud(
            &origin,
            &base.no_proxy("127.0.0.3"),
            &[],
            &miss_prefix,
            PROXY_OUTGOING_IP,
            log.map(|p| (p, miss_needle.as_str())),
        )
        .await;
    }
}
