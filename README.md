# opendal-socks5-layer

一个 [OpenDAL](https://opendal.apache.org) layer，把存储流量路由through SOCKS5 代理。

基于 OpenDAL 0.55 的 `HttpClientLayer` 机制实现：layer 会把 operator 的 HTTP client
替换为一个走 SOCKS5 代理的 client，因此所有基于 HTTP 的 service（S3、OSS、COS、GCS、
WebDAV、OneDrive、Dropbox……）都会经代理访问。

## 用法

```rust
use opendal::services;
use opendal::Operator;
use opendal_socks5_layer::Socks5Config;

let op = Operator::new(services::S3::default().bucket("my-bucket"))?
    .layer(
        Socks5Config::new("127.0.0.1:1080")
            .with_auth("user", "secret") // 可选：代理用户名 / 密码
            .build_layer()?,
    )
    .finish();
# Ok::<(), opendal::Error>(())
```

`Socks5Layer` 是 `Clone` 的，一个 layer 值可以复用到多个 operator 上。

## 配置项

| 方法 | 说明 |
| --- | --- |
| `new(address)` | `host:port`，或完整的 `socks5://` / `socks5h://` URL（URL 里的 scheme 优先） |
| `with_auth(user, pass)` | 代理的用户名 / 密码认证 |
| `remote_dns(bool)` | `true`（默认）= `socks5h`，由代理解析 DNS；`false` = `socks5`，本地解析 |
| `connect_timeout(d)` | 连接代理的超时 |
| `timeout(d)` | 整体请求超时 |

`build_client()` 返回底层的 `opendal::raw::HttpClient`，`apply(reqwest::ClientBuilder)`
则暴露 reqwest 层的 seam，便于和自定义根证书、连接池调优等组合。

## 注意事项

- 只影响基于 HTTP 的 service。无传输层的 service（`fs`、`memory`）以及自带非 HTTP 传输的
  service（`ftp`、`sftp`）不受影响——套上 layer 无害，但也不起作用。
- 该 layer 是**替换**而非包装 operator 的 HTTP client，所以应在其它定制 client 的 layer
  之前应用。工作在 HTTP client 之上的 layer（retry、logging、metrics）不受影响。

## Feature / TLS

reqwest 的 TLS 后端必须和 OpenDAL 编译时选用的一致，Cargo 才能收敛成同一个 reqwest：

- `rustls-tls`（默认）—— 对应 OpenDAL 默认的 `reqwest/rustls-tls`。
- `native-tls` —— 若 OpenDAL 用 native-tls，则 `default-features = false` 后启用它。

## 版本

针对 `opendal = 0.55`（MSRV 1.85）。`HttpClientLayer` 自 OpenDAL 0.54 起为官方推荐方式，
替代了已废弃的 `Operator::update_http_client`。

## 测试

```bash
cargo test
```

集成测试 `tests/socks5_e2e.rs` 会启动一个最小 SOCKS5 服务端和靶 HTTP 服务，验证流量确实
经过代理、认证握手正确，并断言代理不可达时请求失败（即不存在静默直连回退）。

## License

Apache-2.0
