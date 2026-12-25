//! Integration tests against real proxy daemons (`tinyproxy`, `squid`, and
//! `dante`).
//!
//! All tests in this file are `#[ignore]` so `cargo test` stays hermetic and
//! fast. Run them with `scripts/run-real-proxy-tests.sh` (or in CI via
//! `cargo test --test real_proxies -- --ignored`). Once enabled, missing env
//! vars or unreachable daemons fail hard rather than silently skipping.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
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
use tokio::net::TcpStream;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::PrivateKeyDer;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

const PROXY_OUTGOING_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
const DIRECT_LOCAL_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
const TEST_BUCKET: &str = "test-bucket";
const LARGE_OBJECT_BYTES: usize = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Environment and assertion helpers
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
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if let Ok(contents) = std::fs::read_to_string(log_path) {
            if contents.contains(needle) {
                return;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            let tail = std::fs::read_to_string(log_path)
                .map(|s| {
                    let lines: Vec<&str> = s.lines().rev().take(20).collect();
                    lines.into_iter().rev().collect::<Vec<_>>().join("\n")
                })
                .unwrap_or_else(|err| format!("<unreadable: {err}>"));
            panic!("expected proxy log {log_path} to contain {needle:?}, last lines:\n{tail}");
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
    secrets: &[&str],
    err: &opendal::Error,
    cfg: &ProxyConfig,
    layer: &ProxyLayer,
) {
    let display = format!("{err}");
    let debug = format!("{err:?}");
    let cfg_debug = format!("{cfg:?}");
    let layer_debug = format!("{layer:?}");
    let proxy_err_str = proxy_error(err)
        .map(|pe| format!("{pe} / {pe:?}"))
        .unwrap_or_default();

    for secret in secrets {
        assert!(!secret.is_empty());
        assert!(
            !display.contains(secret),
            "secret leaked in Error Display: {display}"
        );
        assert!(
            !debug.contains(secret),
            "secret leaked in Error Debug: {debug}"
        );
        assert!(
            !cfg_debug.contains(secret),
            "secret leaked in ProxyConfig Debug: {cfg_debug}"
        );
        assert!(
            !layer_debug.contains(secret),
            "secret leaked in ProxyLayer Debug: {layer_debug}"
        );
        assert!(
            !proxy_err_str.contains(secret),
            "secret leaked in ProxyError: {proxy_err_str}"
        );
    }
}

// ---------------------------------------------------------------------------
// Minimal SHA-256 (FIPS 180-4) so 64 MiB hash checks need no extra dev-deps
// ---------------------------------------------------------------------------

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut process_block = |block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    };

    let (chunks, rem) = data.as_chunks::<64>();
    for chunk in chunks {
        process_block(chunk);
    }
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_pad_len = if rem.len() < 56 { 64 } else { 128 };
    pad[total_pad_len - 8..total_pad_len].copy_from_slice(&bit_len.to_be_bytes());
    for block in pad[..total_pad_len].as_chunks::<64>().0 {
        process_block(block);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn generate_payload(len: usize, seed: u8) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15 ^ u64::from(seed);
    for chunk in buf.chunks_mut(8) {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    buf
}

// ---------------------------------------------------------------------------
// Dead address & TLS helpers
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
    let client = client.unwrap();
    let (server, _) = server.unwrap();
    let addr = client.local_addr().unwrap();
    DeadAddress {
        addr,
        _client: client,
        _server: server,
    }
}

struct TestTls {
    server_config: Arc<ServerConfig>,
    ca_pem: String,
}

fn generate_test_tls() -> TestTls {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "RealProxyOriginCA");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut server_params = CertificateParams::default();
    server_params.subject_alt_names = vec![
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        SanType::DnsName("localhost".try_into().unwrap()),
    ];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server_params.not_before = (SystemTime::now() - Duration::from_secs(3600)).into();
    server_params.not_after = (SystemTime::now() + Duration::from_secs(86400)).into();
    let server_key = KeyPair::generate().unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();

    let provider = Arc::new(aws_lc_rs::default_provider());
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![server_cert.der().clone()],
            PrivateKeyDer::Pkcs8(server_key.serialize_der().into()),
        )
        .unwrap();

    TestTls {
        server_config: Arc::new(server_config),
        ca_pem: ca_cert.pem(),
    }
}

/// Spawn a TCP listener that accepts connections and never speaks TLS, used to
/// trigger `connect_timeout` through a real proxy.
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
    ca_pem: Option<String>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl S3MockOrigin {
    fn take_requests(&self) -> Vec<RecordedRequest> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

async fn spawn_s3_http() -> S3MockOrigin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let reqs = requests.clone();

    tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let objects = objects.clone();
            let reqs = reqs.clone();
            tokio::spawn(async move {
                serve_s3_connection(stream, peer.ip(), objects, reqs).await;
            });
        }
    });

    S3MockOrigin {
        addr,
        ca_pem: None,
        requests,
    }
}

async fn spawn_s3_https() -> S3MockOrigin {
    let tls = generate_test_tls();
    let acceptor = TlsAcceptor::from(tls.server_config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let reqs = requests.clone();

    tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let objects = objects.clone();
            let reqs = reqs.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                serve_s3_connection(tls_stream, peer.ip(), objects, reqs).await;
            });
        }
    });

    S3MockOrigin {
        addr,
        ca_pem: Some(tls.ca_pem),
        requests,
    }
}

async fn read_header_block<S: AsyncRead + Unpin>(
    stream: &mut S,
    leftover: &mut Vec<u8>,
) -> Option<String> {
    let mut buf = [0u8; 4096];
    loop {
        if let Some(pos) = leftover.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&leftover[..pos]).to_string();
            leftover.drain(..pos + 4);
            return Some(head);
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

async fn read_line_buffered<S: AsyncRead + Unpin>(
    stream: &mut S,
    leftover: &mut Vec<u8>,
) -> Option<String> {
    let mut buf = [0u8; 1024];
    loop {
        if let Some(pos) = leftover.windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&leftover[..pos]).to_string();
            leftover.drain(..pos + 2);
            return Some(line);
        }
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        leftover.extend_from_slice(&buf[..n]);
    }
}

async fn read_chunked_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    leftover: &mut Vec<u8>,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let size_line = read_line_buffered(stream, leftover).await?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).ok()?;
        if size == 0 {
            // Drain trailer lines up to final CRLF.
            loop {
                let line = read_line_buffered(stream, leftover).await?;
                if line.is_empty() {
                    break;
                }
            }
            return Some(out);
        }
        let chunk = read_exact_buffered(stream, leftover, size).await?;
        out.extend_from_slice(&chunk);
        // Consume trailing CRLF after chunk payload.
        let crlf = read_exact_buffered(stream, leftover, 2).await?;
        if crlf != b"\r\n" {
            return None;
        }
    }
}

fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        (k == key).then(|| percent_decode(v))
    })
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn serve_s3_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer_ip: IpAddr,
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
) {
    let mut leftover = Vec::new();
    while let Some(head) = read_header_block(&mut stream, &mut leftover).await {
        let mut lines = head.split("\r\n");
        let Some(request_line) = lines.next() else {
            return;
        };
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or_default().to_string();
        let target = parts.next().unwrap_or_default().to_string();

        let mut content_length: usize = 0;
        let mut is_chunked = false;
        let mut expect_continue = false;
        let mut range_header: Option<String> = None;
        let mut close_conn = false;

        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse().unwrap_or(0);
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("expect")
                && value.eq_ignore_ascii_case("100-continue")
            {
                expect_continue = true;
            } else if name.eq_ignore_ascii_case("range") {
                range_header = Some(value.to_string());
            } else if name.eq_ignore_ascii_case("connection") && value.eq_ignore_ascii_case("close")
            {
                close_conn = true;
            }
        }

        if expect_continue
            && stream
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .is_err()
        {
            return;
        }

        let body = if is_chunked {
            let Some(b) = read_chunked_body(&mut stream, &mut leftover).await else {
                return;
            };
            b
        } else if content_length > 0 {
            let Some(b) = read_exact_buffered(&mut stream, &mut leftover, content_length).await
            else {
                return;
            };
            b
        } else {
            Vec::new()
        };

        requests.lock().unwrap().push(RecordedRequest {
            method: method.clone(),
            target: target.clone(),
            peer_ip,
        });

        let (raw_path, query) = target.split_once('?').unwrap_or((&target, ""));
        let decoded_path = percent_decode(raw_path);
        let trimmed = decoded_path.trim_start_matches('/');
        let key_opt = trimmed
            .strip_prefix(TEST_BUCKET)
            .map(|rest| rest.trim_start_matches('/'));

        let conn_hdr = if close_conn { "close" } else { "keep-alive" };

        let write_ok = match (method.as_str(), key_opt) {
            ("PUT", Some(key)) if !key.is_empty() => {
                let len = body.len();
                objects.lock().unwrap().insert(key.to_string(), body);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nETag: \"len-{len}\"\r\nContent-Length: 0\r\nConnection: {conn_hdr}\r\n\r\n"
                );
                stream.write_all(resp.as_bytes()).await.is_ok()
            }
            ("GET", Some("")) => {
                let prefix = query_param(query, "prefix").unwrap_or_default();
                let entries: Vec<(String, usize)> = objects
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|(k, _)| k.starts_with(&prefix))
                    .map(|(k, v)| (k.clone(), v.len()))
                    .collect();
                let mut xml = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                     <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                     <Name>{TEST_BUCKET}</Name>\
                     <Prefix>{}</Prefix>\
                     <KeyCount>{}</KeyCount>\
                     <IsTruncated>false</IsTruncated>",
                    xml_escape(&prefix),
                    entries.len()
                );
                for (k, size) in entries {
                    xml.push_str(&format!(
                        "<Contents><Key>{}</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified><Size>{size}</Size><ETag>\"len-{size}\"</ETag></Contents>",
                        xml_escape(&k)
                    ));
                }
                xml.push_str("</ListBucketResult>");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n{xml}",
                    xml.len()
                );
                stream.write_all(resp.as_bytes()).await.is_ok()
            }
            ("GET", Some(key)) => {
                let data = objects.lock().unwrap().get(key).cloned();
                match data {
                    Some(bytes) => {
                        let total = bytes.len();
                        if let Some(range) = range_header
                            .as_deref()
                            .and_then(|r| r.strip_prefix("bytes="))
                        {
                            let (s_str, e_str) = range.split_once('-').unwrap_or(("0", ""));
                            let start: usize = s_str.parse().unwrap_or(0);
                            let end: usize = if e_str.is_empty() {
                                total.saturating_sub(1)
                            } else {
                                e_str.parse::<usize>().unwrap_or(total - 1).min(total - 1)
                            };
                            let slice = if start <= end && start < total {
                                &bytes[start..=end]
                            } else {
                                &[]
                            };
                            let head = format!(
                                "HTTP/1.1 206 Partial Content\r\n\
                                 ETag: \"len-{total}\"\r\n\
                                 Content-Range: bytes {start}-{end}/{total}\r\n\
                                 Content-Length: {}\r\n\
                                 Connection: {conn_hdr}\r\n\r\n",
                                slice.len()
                            );
                            stream.write_all(head.as_bytes()).await.is_ok()
                                && stream.write_all(slice).await.is_ok()
                        } else {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\n\
                                 ETag: \"len-{total}\"\r\n\
                                 Content-Length: {total}\r\n\
                                 Connection: {conn_hdr}\r\n\r\n"
                            );
                            stream.write_all(head.as_bytes()).await.is_ok()
                                && stream.write_all(&bytes).await.is_ok()
                        }
                    }
                    None => {
                        let body = "<Error><Code>NoSuchKey</Code></Error>";
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n{body}",
                            body.len()
                        );
                        stream.write_all(resp.as_bytes()).await.is_ok()
                    }
                }
            }
            ("HEAD", Some(key)) => {
                let size = objects.lock().unwrap().get(key).map(Vec::len);
                match size {
                    Some(total) => {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nETag: \"len-{total}\"\r\nContent-Length: {total}\r\nConnection: {conn_hdr}\r\n\r\n"
                        );
                        stream.write_all(resp.as_bytes()).await.is_ok()
                    }
                    None => {
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: {conn_hdr}\r\n\r\n"
                        );
                        stream.write_all(resp.as_bytes()).await.is_ok()
                    }
                }
            }
            ("DELETE", Some(key)) => {
                objects.lock().unwrap().remove(key);
                let resp = format!(
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: {conn_hdr}\r\n\r\n"
                );
                stream.write_all(resp.as_bytes()).await.is_ok()
            }
            _ => {
                let resp = format!(
                    "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: {conn_hdr}\r\n\r\n"
                );
                stream.write_all(resp.as_bytes()).await.is_ok()
            }
        };

        if !write_ok || stream.flush().await.is_err() || close_conn {
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// Operator builders
// ---------------------------------------------------------------------------

fn build_s3_operator(
    endpoint: &str,
    cfg: &ProxyConfig,
    ca_pems: &[&[u8]],
) -> (Operator, ProxyLayer) {
    let mut builder = reqwest::Client::builder();
    for pem in ca_pems {
        let cert = reqwest::Certificate::from_pem(pem).unwrap();
        builder = builder.add_root_certificate(cert);
    }
    let layer = cfg.build_layer_with(builder).unwrap();
    let op = Operator::new(
        services::S3::default()
            .endpoint(endpoint)
            .bucket(TEST_BUCKET)
            .region("us-east-1")
            .access_key_id("test-access-key")
            .secret_access_key("test-secret-key")
            .disable_config_load(),
    )
    .unwrap()
    .layer(layer.clone());
    (op, layer)
}

fn build_http_operator(
    endpoint: &str,
    cfg: &ProxyConfig,
    ca_pems: &[&[u8]],
) -> (Operator, ProxyLayer) {
    let mut builder = reqwest::Client::builder();
    for pem in ca_pems {
        let cert = reqwest::Certificate::from_pem(pem).unwrap();
        builder = builder.add_root_certificate(cert);
    }
    let layer = cfg.build_layer_with(builder).unwrap();
    let op = Operator::new(services::Http::default().endpoint(endpoint))
        .unwrap()
        .layer(layer.clone());
    (op, layer)
}

/// Exercise write, read, and list via OpenDAL S3 and assert every origin
/// connection arrived from `expected_peer_ip`.
async fn exercise_s3_crud(
    origin: &S3MockOrigin,
    endpoint: &str,
    cfg: &ProxyConfig,
    ca_pems: &[&[u8]],
    prefix: &str,
    expected_peer_ip: IpAddr,
) {
    let _ = origin.take_requests();
    let (op, _) = build_s3_operator(endpoint, cfg, ca_pems);

    let key_a = format!("{prefix}/alpha.txt");
    let key_b = format!("{prefix}/beta.txt");
    let payload_a = format!("payload-alpha-{prefix}");
    let payload_b = format!("payload-beta-{prefix}");

    op.write(&key_a, payload_a.clone()).await.unwrap();
    op.write(&key_b, payload_b.clone()).await.unwrap();

    assert_eq!(op.read(&key_a).await.unwrap().to_bytes(), payload_a);
    assert_eq!(op.read(&key_b).await.unwrap().to_bytes(), payload_b);

    let mut listed: Vec<String> = op
        .list(&format!("{prefix}/"))
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.path().to_string())
        .filter(|p| !p.ends_with('/'))
        .collect();
    listed.sort();
    assert_eq!(listed, vec![key_a, key_b]);

    let seen = origin.take_requests();
    assert!(
        seen.len() >= 5,
        "expected >= 5 S3 requests (2 PUT + 2 GET + 1 LIST), got {}",
        seen.len()
    );
    for req in &seen {
        assert_eq!(
            req.peer_ip, expected_peer_ip,
            "unexpected source IP for {} {}: got {}, expected {}",
            req.method, req.target, req.peer_ip, expected_peer_ip
        );
    }
}

/// Upload and download a 64 MiB payload through OpenDAL S3 and verify SHA-256.
async fn exercise_64mib_transfer(
    origin: &S3MockOrigin,
    endpoint: &str,
    cfg: &ProxyConfig,
    ca_pems: &[&[u8]],
    key: &str,
    seed: u8,
) {
    // Sanity-check our SHA-256 implementation against the standard "abc" vector.
    assert_eq!(
        sha256(b"abc"),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]
    );

    let _ = origin.take_requests();
    let (op, _) = build_s3_operator(endpoint, cfg, ca_pems);
    let data = generate_payload(LARGE_OBJECT_BYTES, seed);
    let expected_hash = sha256(&data);

    op.write(key, data).await.unwrap();
    let downloaded = op.read(key).await.unwrap().to_bytes();
    assert_eq!(downloaded.len(), LARGE_OBJECT_BYTES);
    assert_eq!(sha256(&downloaded), expected_hash);

    let seen = origin.take_requests();
    assert!(
        seen.len() >= 2,
        "expected PUT and GET for 64 MiB transfer, got {}",
        seen.len()
    );
    for req in &seen {
        assert_eq!(req.peer_ip, PROXY_OUTGOING_IP);
    }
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
    let squid_user = require_env("REAL_PROXY_SQUID_USER");
    let squid_pass = require_env("REAL_PROXY_SQUID_PASS");
    let squid_ca = read_pem_cert(&require_env("REAL_PROXY_SQUID_CA_CERT"));
    let squid_log = require_env("REAL_PROXY_SQUID_LOG");
    assert!(Path::new(&squid_log).exists(), "squid log file must exist");

    let http_origin = spawn_s3_http().await;
    let https_origin = spawn_s3_https().await;
    let http_ep = format!("http://{}", http_origin.addr);
    let https_ep = format!("https://{}", https_origin.addr);
    let origin_ca = https_origin.ca_pem.as_deref().unwrap().as_bytes();

    // Open HTTP proxy -> HTTP & HTTPS origins.
    let cfg_http = ProxyConfig::http(&squid_http);
    exercise_s3_crud(
        &http_origin,
        &http_ep,
        &cfg_http,
        &[],
        "squid-http-plain",
        PROXY_OUTGOING_IP,
    )
    .await;
    assert_log_contains(&squid_log, "squid-http-plain/alpha.txt").await;

    exercise_s3_crud(
        &https_origin,
        &https_ep,
        &cfg_http,
        &[origin_ca],
        "squid-http-tls",
        PROXY_OUTGOING_IP,
    )
    .await;
    assert_log_contains(&squid_log, &format!("CONNECT {}", https_origin.addr)).await;

    // Authenticated HTTP proxy -> HTTP & HTTPS origins.
    let cfg_auth_http = ProxyConfig::http(&squid_auth_http).with_auth(&squid_user, &squid_pass);
    exercise_s3_crud(
        &http_origin,
        &http_ep,
        &cfg_auth_http,
        &[],
        "squid-auth-http-plain",
        PROXY_OUTGOING_IP,
    )
    .await;
    assert_log_contains(&squid_log, "squid-auth-http-plain/alpha.txt").await;

    exercise_s3_crud(
        &https_origin,
        &https_ep,
        &cfg_auth_http,
        &[origin_ca],
        "squid-auth-http-tls",
        PROXY_OUTGOING_IP,
    )
    .await;

    // Open HTTPS proxy (`https://`) -> HTTP & HTTPS origins.
    let cfg_https = ProxyConfig::https(&squid_https);
    exercise_s3_crud(
        &http_origin,
        &http_ep,
        &cfg_https,
        &[&squid_ca],
        "squid-https-plain",
        PROXY_OUTGOING_IP,
    )
    .await;
    assert_log_contains(&squid_log, "squid-https-plain/alpha.txt").await;

    exercise_s3_crud(
        &https_origin,
        &https_ep,
        &cfg_https,
        &[&squid_ca, origin_ca],
        "squid-https-tls",
        PROXY_OUTGOING_IP,
    )
    .await;

    // Authenticated HTTPS proxy (`https://`) -> HTTP & HTTPS origins.
    let cfg_auth_https = ProxyConfig::https(&squid_auth_https).with_auth(&squid_user, &squid_pass);
    exercise_s3_crud(
        &http_origin,
        &http_ep,
        &cfg_auth_https,
        &[&squid_ca],
        "squid-auth-https-plain",
        PROXY_OUTGOING_IP,
    )
    .await;
    assert_log_contains(&squid_log, "squid-auth-https-plain/alpha.txt").await;

    exercise_s3_crud(
        &https_origin,
        &https_ep,
        &cfg_auth_https,
        &[&squid_ca, origin_ca],
        "squid-auth-https-tls",
        PROXY_OUTGOING_IP,
    )
    .await;

    // 64 MiB upload + download + SHA-256 verification over plain HTTP and HTTPS CONNECT.
    exercise_64mib_transfer(
        &http_origin,
        &http_ep,
        &cfg_http,
        &[],
        "squid-64mib-http.bin",
        1,
    )
    .await;
    exercise_64mib_transfer(
        &https_origin,
        &https_ep,
        &cfg_auth_https,
        &[&squid_ca, origin_ca],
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
    let squid_user = require_env("REAL_PROXY_SQUID_USER");
    let squid_pass = require_env("REAL_PROXY_SQUID_PASS");
    let squid_ca = read_pem_cert(&require_env("REAL_PROXY_SQUID_CA_CERT"));

    let wrong_pass = "wrong-squid-secret-777";
    let secrets = [squid_pass.as_str(), wrong_pass];

    let http_origin = spawn_s3_http().await;
    let https_origin = spawn_s3_https().await;
    let http_ep = format!("http://{}", http_origin.addr);
    let https_ep = format!("https://{}", https_origin.addr);
    let origin_ca = https_origin.ca_pem.as_deref().unwrap().as_bytes();
    let dead_proxy = dead_address().await;
    let dead_target = dead_address().await;

    // 1. Proxy not running -> Unreachable (temporary).
    for (cfg, ep, cas) in [
        (
            ProxyConfig::http(dead_proxy.addr.to_string()).with_auth(&squid_user, wrong_pass),
            http_ep.as_str(),
            &[][..],
        ),
        (
            ProxyConfig::http(dead_proxy.addr.to_string()).with_auth(&squid_user, wrong_pass),
            https_ep.as_str(),
            &[origin_ca][..],
        ),
    ] {
        let (op, layer) = build_http_operator(ep, &cfg, cas);
        let err = op.read("/file").await.unwrap_err();
        assert_eq!(
            proxy_error(&err).map(ProxyError::kind),
            Some(ProxyErrorKind::Unreachable),
            "dead proxy must classify as Unreachable: {err:?}"
        );
        assert!(err.is_temporary());
        assert_no_secrets(&secrets, &err, &cfg, &layer);
    }

    // Bad CA cert on `https://` proxy -> Unreachable.
    let bad_ca_cfg = ProxyConfig::https(&squid_https);
    let (op, layer) = build_http_operator(&http_ep, &bad_ca_cfg, &[]);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::Unreachable),
        "untrusted https:// squid cert must classify as Unreachable: {err:?}"
    );
    assert_no_secrets(&secrets, &err, &bad_ca_cfg, &layer);

    // 2. Wrong / missing credentials on HTTP and HTTPS Squid auth ports -> AuthFailed (permanent).
    let auth_cases: Vec<(ProxyConfig, &str, Vec<&[u8]>)> = vec![
        (
            ProxyConfig::http(&squid_auth_http).with_auth(&squid_user, wrong_pass),
            http_ep.as_str(),
            vec![],
        ),
        (
            ProxyConfig::http(&squid_auth_http),
            http_ep.as_str(),
            vec![],
        ),
        (
            ProxyConfig::http(&squid_auth_http).with_auth(&squid_user, wrong_pass),
            https_ep.as_str(),
            vec![origin_ca],
        ),
        (
            ProxyConfig::https(&squid_auth_https).with_auth(&squid_user, wrong_pass),
            http_ep.as_str(),
            vec![&squid_ca],
        ),
        (
            ProxyConfig::https(&squid_auth_https).with_auth(&squid_user, wrong_pass),
            https_ep.as_str(),
            vec![&squid_ca, origin_ca],
        ),
    ];
    for (cfg, ep, cas) in auth_cases {
        let (op, layer) = build_http_operator(ep, &cfg, &cas);
        let err = op.read("/file").await.unwrap_err();
        assert_eq!(
            proxy_error(&err).map(ProxyError::kind),
            Some(ProxyErrorKind::AuthFailed),
            "squid bad/missing auth on {ep} must classify as AuthFailed: {err:?}"
        );
        assert!(err.is_permanent());
        assert_no_secrets(&secrets, &err, &cfg, &layer);
    }

    // 3. Proxy rejects by ACL rule (`blocked.realproxy.invalid`):
    //    - HTTPS CONNECT -> Squid returns 403 -> Rejected.
    //    - Plaintext HTTP -> Squid returns 403 -> indistinguishable from origin 403 -> None (documented).
    let open_cfg = ProxyConfig::http(&squid_http);
    let (op, layer) = build_http_operator("https://blocked.realproxy.invalid", &open_cfg, &[]);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::Rejected),
        "squid ACL deny on HTTPS CONNECT must classify as Rejected: {err:?}"
    );
    assert_no_secrets(&secrets, &err, &open_cfg, &layer);

    let (op, layer) = build_http_operator("http://blocked.realproxy.invalid", &open_cfg, &[]);
    let err = op.read("/file").await.unwrap_err();
    assert!(
        proxy_error(&err).is_none(),
        "squid ACL 403 on plaintext HTTP is indistinguishable from origin 403 and must stay untagged: {err:?}"
    );
    assert_no_secrets(&secrets, &err, &open_cfg, &layer);

    // 4. Proxy cannot reach target (dead port):
    //    - HTTPS CONNECT -> Squid returns 503 -> Rejected.
    //    - Plaintext HTTP -> Squid returns 503 -> indistinguishable from origin 503 -> None (documented).
    let (op, layer) = build_http_operator(&format!("https://{}", dead_target.addr), &open_cfg, &[]);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::Rejected),
        "squid unreachable target on HTTPS CONNECT must classify as Rejected: {err:?}"
    );
    assert_no_secrets(&secrets, &err, &open_cfg, &layer);

    let (op, layer) = build_http_operator(&format!("http://{}", dead_target.addr), &open_cfg, &[]);
    let err = op.read("/file").await.unwrap_err();
    assert!(
        proxy_error(&err).is_none(),
        "squid 503 on plaintext HTTP target is indistinguishable from origin 503 and must stay untagged: {err:?}"
    );
    assert_no_secrets(&secrets, &err, &open_cfg, &layer);

    // 5. Connect timeout through Squid to stalled HTTPS origin -> TimedOut.
    let stalled = spawn_stalled_tls_origin().await;
    let timeout_cfg = ProxyConfig::http(&squid_http).connect_timeout(Duration::from_millis(250));
    let (op, layer) = build_http_operator(&format!("https://{stalled}"), &timeout_cfg, &[]);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::TimedOut),
        "stalled TLS connect through squid must classify as TimedOut: {err:?}"
    );
    assert!(err.is_temporary());
    assert_no_secrets(&secrets, &err, &timeout_cfg, &layer);
}

// ---------------------------------------------------------------------------
// 3. Dante SOCKS5 (open/auth, CRUD + 64 MiB + errors)
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires real proxy daemons; run via scripts/run-real-proxy-tests.sh"]
async fn dante_socks5_read_write_list_64mib_and_errors() {
    let dante_open = require_env("REAL_PROXY_DANTE");
    let dante_auth = require_env("REAL_PROXY_DANTE_AUTH");
    let dante_user = require_env("REAL_PROXY_DANTE_USER");
    let dante_pass = require_env("REAL_PROXY_DANTE_PASS");
    let dante_log = require_env("REAL_PROXY_DANTE_LOG");
    let dante_auth_log = require_env("REAL_PROXY_DANTE_AUTH_LOG");

    let wrong_pass = "wrong-dante-secret-888";
    let secrets = [dante_pass.as_str(), wrong_pass];

    let http_origin = spawn_s3_http().await;
    let https_origin = spawn_s3_https().await;
    let http_ep = format!("http://{}", http_origin.addr);
    let https_ep = format!("https://{}", https_origin.addr);
    let origin_ca = https_origin.ca_pem.as_deref().unwrap().as_bytes();

    // Open SOCKS5 (`socks5h://` and `socks5://`) -> HTTP & HTTPS origins.
    let cfg_open = ProxyConfig::socks5(&dante_open);
    exercise_s3_crud(
        &http_origin,
        &http_ep,
        &cfg_open,
        &[],
        "dante-open-http",
        PROXY_OUTGOING_IP,
    )
    .await;
    assert_log_contains(
        &dante_log,
        &format!("127.0.0.1.{}", http_origin.addr.port()),
    )
    .await;

    exercise_s3_crud(
        &https_origin,
        &https_ep,
        &cfg_open,
        &[origin_ca],
        "dante-open-https",
        PROXY_OUTGOING_IP,
    )
    .await;
    assert_log_contains(
        &dante_log,
        &format!("127.0.0.1.{}", https_origin.addr.port()),
    )
    .await;

    let cfg_local_dns = ProxyConfig::socks5(&dante_open).remote_dns(false);
    exercise_s3_crud(
        &http_origin,
        &http_ep,
        &cfg_local_dns,
        &[],
        "dante-localdns-http",
        PROXY_OUTGOING_IP,
    )
    .await;

    // Authenticated SOCKS5 -> HTTP & HTTPS origins.
    let cfg_auth = ProxyConfig::socks5(&dante_auth).with_auth(&dante_user, &dante_pass);
    exercise_s3_crud(
        &http_origin,
        &http_ep,
        &cfg_auth,
        &[],
        "dante-auth-http",
        PROXY_OUTGOING_IP,
    )
    .await;
    assert_log_contains(&dante_auth_log, &format!("username%{dante_user}@")).await;

    exercise_s3_crud(
        &https_origin,
        &https_ep,
        &cfg_auth,
        &[origin_ca],
        "dante-auth-https",
        PROXY_OUTGOING_IP,
    )
    .await;

    // 64 MiB upload + download + SHA-256 verification over authenticated SOCKS5.
    exercise_64mib_transfer(
        &https_origin,
        &https_ep,
        &cfg_auth,
        &[origin_ca],
        "dante-64mib-https.bin",
        3,
    )
    .await;

    // Errors against real Dante:
    let dead_proxy = dead_address().await;
    let dead_target = dead_address().await;

    // 1. Proxy not running -> Unreachable.
    let cfg_dead =
        ProxyConfig::socks5(dead_proxy.addr.to_string()).with_auth(&dante_user, wrong_pass);
    let (op, layer) = build_http_operator(&http_ep, &cfg_dead, &[]);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::Unreachable),
        "dead SOCKS5 proxy must classify as Unreachable: {err:?}"
    );
    assert!(err.is_temporary());
    assert_no_secrets(&secrets, &err, &cfg_dead, &layer);

    // 2. Wrong password & missing credentials -> AuthFailed (permanent).
    for cfg in [
        ProxyConfig::socks5(&dante_auth).with_auth(&dante_user, wrong_pass),
        ProxyConfig::socks5(&dante_auth),
    ] {
        for (ep, cas) in [
            (http_ep.as_str(), &[][..]),
            (https_ep.as_str(), &[origin_ca][..]),
        ] {
            let (op, layer) = build_http_operator(ep, &cfg, cas);
            let err = op.read("/file").await.unwrap_err();
            assert_eq!(
                proxy_error(&err).map(ProxyError::kind),
                Some(ProxyErrorKind::AuthFailed),
                "dante bad/missing auth on {ep} must classify as AuthFailed: {err:?}"
            );
            assert!(err.is_permanent());
            assert_no_secrets(&secrets, &err, &cfg, &layer);
        }
    }

    // 3. Dante rule-blocked destination (`127.0.0.99:80`) -> Rejected (both HTTP & HTTPS).
    for ep in ["http://127.0.0.99:80", "https://127.0.0.99:443"] {
        let (op, layer) = build_http_operator(ep, &cfg_open, &[]);
        let err = op.read("/file").await.unwrap_err();
        assert_eq!(
            proxy_error(&err).map(ProxyError::kind),
            Some(ProxyErrorKind::Rejected),
            "dante rule block on {ep} must classify as Rejected: {err:?}"
        );
        assert_no_secrets(&secrets, &err, &cfg_open, &layer);
    }

    // 4. Dante cannot reach target (dead port) -> Rejected (both HTTP & HTTPS).
    for ep in [
        format!("http://{}", dead_target.addr),
        format!("https://{}", dead_target.addr),
    ] {
        let (op, layer) = build_http_operator(&ep, &cfg_open, &[]);
        let err = op.read("/file").await.unwrap_err();
        assert_eq!(
            proxy_error(&err).map(ProxyError::kind),
            Some(ProxyErrorKind::Rejected),
            "dante unreachable target {ep} must classify as Rejected: {err:?}"
        );
        assert_no_secrets(&secrets, &err, &cfg_open, &layer);
    }

    // 5. Connect timeout through Dante -> TimedOut.
    let stalled = spawn_stalled_tls_origin().await;
    let timeout_cfg = ProxyConfig::socks5(&dante_open).connect_timeout(Duration::from_millis(250));
    let (op, layer) = build_http_operator(&format!("https://{stalled}"), &timeout_cfg, &[]);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::TimedOut),
        "stalled TLS connect through dante must classify as TimedOut: {err:?}"
    );
    assert!(err.is_temporary());
    assert_no_secrets(&secrets, &err, &timeout_cfg, &layer);
}

// ---------------------------------------------------------------------------
// 4. Tinyproxy (open + filter, BasicAuth, CRUD + 64 MiB + errors)
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires real proxy daemons; run via scripts/run-real-proxy-tests.sh"]
async fn tinyproxy_http_proxy_read_write_list_64mib_and_errors() {
    let tp_open = require_env("REAL_PROXY_TINYPROXY");
    let tp_auth = require_env("REAL_PROXY_TINYPROXY_AUTH");
    let tp_user = require_env("REAL_PROXY_TINYPROXY_USER");
    let tp_pass = require_env("REAL_PROXY_TINYPROXY_PASS");
    let tp_log = require_env("REAL_PROXY_TINYPROXY_LOG");
    let tp_auth_log = require_env("REAL_PROXY_TINYPROXY_AUTH_LOG");

    let wrong_pass = "wrong-tinyproxy-secret-666";
    let secrets = [tp_pass.as_str(), wrong_pass];

    let http_origin = spawn_s3_http().await;
    let https_origin = spawn_s3_https().await;
    let http_ep = format!("http://{}", http_origin.addr);
    let https_ep = format!("https://{}", https_origin.addr);
    let origin_ca = https_origin.ca_pem.as_deref().unwrap().as_bytes();

    // Open tinyproxy -> HTTP & HTTPS origins.
    let cfg_open = ProxyConfig::http(&tp_open);
    exercise_s3_crud(
        &http_origin,
        &http_ep,
        &cfg_open,
        &[],
        "tinyproxy-open-http",
        PROXY_OUTGOING_IP,
    )
    .await;
    assert_log_contains(&tp_log, "tinyproxy-open-http/alpha.txt").await;

    exercise_s3_crud(
        &https_origin,
        &https_ep,
        &cfg_open,
        &[origin_ca],
        "tinyproxy-open-https",
        PROXY_OUTGOING_IP,
    )
    .await;
    assert_log_contains(&tp_log, &format!("CONNECT {}", https_origin.addr)).await;

    // Authenticated tinyproxy -> HTTP & HTTPS origins.
    let cfg_auth = ProxyConfig::http(&tp_auth).with_auth(&tp_user, &tp_pass);
    exercise_s3_crud(
        &http_origin,
        &http_ep,
        &cfg_auth,
        &[],
        "tinyproxy-auth-http",
        PROXY_OUTGOING_IP,
    )
    .await;
    assert_log_contains(&tp_auth_log, "tinyproxy-auth-http/alpha.txt").await;

    exercise_s3_crud(
        &https_origin,
        &https_ep,
        &cfg_auth,
        &[origin_ca],
        "tinyproxy-auth-https",
        PROXY_OUTGOING_IP,
    )
    .await;
    assert_log_contains(&tp_auth_log, &format!("CONNECT {}", https_origin.addr)).await;

    // 64 MiB upload + download + SHA-256 verification over authenticated tinyproxy HTTPS CONNECT.
    exercise_64mib_transfer(
        &https_origin,
        &https_ep,
        &cfg_auth,
        &[origin_ca],
        "tinyproxy-64mib-https.bin",
        4,
    )
    .await;

    let dead_proxy = dead_address().await;
    let dead_target = dead_address().await;

    // 1. Proxy not running -> Unreachable (temporary).
    let cfg_dead = ProxyConfig::http(dead_proxy.addr.to_string()).with_auth(&tp_user, wrong_pass);
    let (op, layer) = build_http_operator(&http_ep, &cfg_dead, &[]);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::Unreachable),
        "dead tinyproxy must classify as Unreachable: {err:?}"
    );
    assert!(err.is_temporary());
    assert_no_secrets(&secrets, &err, &cfg_dead, &layer);

    // 2. Wrong & missing credentials -> AuthFailed (permanent).
    for cfg in [
        ProxyConfig::http(&tp_auth).with_auth(&tp_user, wrong_pass),
        ProxyConfig::http(&tp_auth),
    ] {
        for (ep, cas) in [
            (http_ep.as_str(), &[][..]),
            (https_ep.as_str(), &[origin_ca][..]),
        ] {
            let (op, layer) = build_http_operator(ep, &cfg, cas);
            let err = op.read("/file").await.unwrap_err();
            assert_eq!(
                proxy_error(&err).map(ProxyError::kind),
                Some(ProxyErrorKind::AuthFailed),
                "tinyproxy bad/missing auth on {ep} must classify as AuthFailed: {err:?}"
            );
            assert!(err.is_permanent());
            assert_no_secrets(&secrets, &err, &cfg, &layer);
        }
    }

    // 3. Tinyproxy Filter rule (`blocked.realproxy.invalid`):
    //    - HTTPS CONNECT -> tinyproxy returns 403 -> Rejected.
    //    - Plaintext HTTP -> tinyproxy returns 403 -> untagged (documented).
    let (op, layer) = build_http_operator("https://blocked.realproxy.invalid", &cfg_open, &[]);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::Rejected),
        "tinyproxy filter block on HTTPS CONNECT must classify as Rejected: {err:?}"
    );
    assert_no_secrets(&secrets, &err, &cfg_open, &layer);

    let (op, layer) = build_http_operator("http://blocked.realproxy.invalid", &cfg_open, &[]);
    let err = op.read("/file").await.unwrap_err();
    assert!(
        proxy_error(&err).is_none(),
        "tinyproxy filter 403 on plaintext HTTP must stay untagged: {err:?}"
    );
    assert_no_secrets(&secrets, &err, &cfg_open, &layer);

    // 4. Tinyproxy cannot reach target (dead port):
    //    - HTTPS CONNECT -> tinyproxy returns 500/502 -> Rejected.
    //    - Plaintext HTTP -> tinyproxy returns 500/502 -> untagged (documented).
    let (op, layer) = build_http_operator(&format!("https://{}", dead_target.addr), &cfg_open, &[]);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::Rejected),
        "tinyproxy unreachable target on HTTPS CONNECT must classify as Rejected: {err:?}"
    );
    assert_no_secrets(&secrets, &err, &cfg_open, &layer);

    let (op, layer) = build_http_operator(&format!("http://{}", dead_target.addr), &cfg_open, &[]);
    let err = op.read("/file").await.unwrap_err();
    assert!(
        proxy_error(&err).is_none(),
        "tinyproxy unreachable target on plaintext HTTP must stay untagged: {err:?}"
    );
    assert_no_secrets(&secrets, &err, &cfg_open, &layer);

    // 5. Connect timeout through tinyproxy -> TimedOut.
    let stalled = spawn_stalled_tls_origin().await;
    let timeout_cfg = ProxyConfig::http(&tp_open).connect_timeout(Duration::from_millis(250));
    let (op, layer) = build_http_operator(&format!("https://{stalled}"), &timeout_cfg, &[]);
    let err = op.read("/file").await.unwrap_err();
    assert_eq!(
        proxy_error(&err).map(ProxyError::kind),
        Some(ProxyErrorKind::TimedOut),
        "stalled TLS connect through tinyproxy must classify as TimedOut: {err:?}"
    );
    assert!(err.is_temporary());
    assert_no_secrets(&secrets, &err, &timeout_cfg, &layer);
}

// ---------------------------------------------------------------------------
// 5. `no_proxy` exclusion list against real proxies
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires real proxy daemons; run via scripts/run-real-proxy-tests.sh"]
async fn real_proxies_no_proxy_bypasses_matching_and_proxies_non_matching() {
    let tp_open = require_env("REAL_PROXY_TINYPROXY");
    let tp_log = require_env("REAL_PROXY_TINYPROXY_LOG");
    let squid_http = require_env("REAL_PROXY_SQUID_HTTP");
    let squid_log = require_env("REAL_PROXY_SQUID_LOG");
    let dante_open = require_env("REAL_PROXY_DANTE");

    let origin = spawn_s3_http().await;
    let ep = format!("http://{}", origin.addr);

    // Tinyproxy: matching `no_proxy` bypasses, non-matching still routes through tinyproxy.
    let tp_bypass = ProxyConfig::http(&tp_open).no_proxy("127.0.0.1");
    exercise_s3_crud(
        &origin,
        &ep,
        &tp_bypass,
        &[],
        "noproxy-bypass-tinyproxy-unique",
        DIRECT_LOCAL_IP,
    )
    .await;
    assert_log_not_contains(&tp_log, "noproxy-bypass-tinyproxy-unique");

    let tp_miss = ProxyConfig::http(&tp_open).no_proxy("127.0.0.3");
    exercise_s3_crud(
        &origin,
        &ep,
        &tp_miss,
        &[],
        "noproxy-miss-tinyproxy-unique",
        PROXY_OUTGOING_IP,
    )
    .await;
    assert_log_contains(&tp_log, "noproxy-miss-tinyproxy-unique/alpha.txt").await;

    // Matching `no_proxy("127.0.0.1")` bypasses Squid (origin sees 127.0.0.1, not in Squid log).
    let squid_bypass = ProxyConfig::http(&squid_http).no_proxy("127.0.0.1");
    exercise_s3_crud(
        &origin,
        &ep,
        &squid_bypass,
        &[],
        "noproxy-bypass-squid-unique",
        DIRECT_LOCAL_IP,
    )
    .await;
    assert_log_not_contains(&squid_log, "noproxy-bypass-squid-unique");

    // Non-matching `no_proxy("127.0.0.3")` still routes through Squid (origin sees 127.0.0.2, in Squid log).
    let squid_miss = ProxyConfig::http(&squid_http).no_proxy("127.0.0.3");
    exercise_s3_crud(
        &origin,
        &ep,
        &squid_miss,
        &[],
        "noproxy-miss-squid-unique",
        PROXY_OUTGOING_IP,
    )
    .await;
    assert_log_contains(&squid_log, "noproxy-miss-squid-unique/alpha.txt").await;

    // Same for Dante SOCKS5.
    let dante_bypass = ProxyConfig::socks5(&dante_open).no_proxy("127.0.0.1");
    exercise_s3_crud(
        &origin,
        &ep,
        &dante_bypass,
        &[],
        "noproxy-bypass-dante",
        DIRECT_LOCAL_IP,
    )
    .await;

    let dante_miss = ProxyConfig::socks5(&dante_open).no_proxy("127.0.0.3");
    exercise_s3_crud(
        &origin,
        &ep,
        &dante_miss,
        &[],
        "noproxy-miss-dante",
        PROXY_OUTGOING_IP,
    )
    .await;
}
