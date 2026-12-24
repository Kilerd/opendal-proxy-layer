use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;

use http::uri::Scheme;
use http::Request;
use http::Response;
use http::StatusCode;
use http::Uri;
use hyper_util::client::proxy::matcher::Matcher;
use opendal_core::Buffer;
use opendal_core::Error;
use opendal_core::ErrorKind;
use opendal_core::HttpBody;
use opendal_core::HttpRedirect;
use opendal_core::HttpTransport;
use opendal_core::Result;
use opendal_http_transport_reqwest::ReqwestTransport;

use crate::error::classify_reqwest_error;
use crate::error::ProxyError;
use crate::error::ProxyErrorKind;
use crate::error::ProxySchemeKind;

/// Internal [`HttpTransport`] that wraps [`ReqwestTransport`] and attaches
/// [`ProxyError`] markers when a proxied request fails due to the proxy.
#[derive(Clone)]
pub(crate) struct ProxyTransport {
    inner: ReqwestTransport,
    matcher: Arc<Matcher>,
    proxy_kind: ProxySchemeKind,
}

impl fmt::Debug for ProxyTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyTransport")
            .field("proxy_kind", &self.proxy_kind)
            .finish()
    }
}

impl ProxyTransport {
    pub(crate) fn new(
        client: reqwest::Client,
        no_proxy: Option<&str>,
        proxy_kind: ProxySchemeKind,
    ) -> Self {
        // Use a dummy proxy URI so credentials are never held by the matcher;
        // `intercept` only inspects the destination scheme and `no_proxy` rules.
        let matcher = Matcher::builder()
            .all("http://proxy.invalid")
            .no(no_proxy.unwrap_or(""))
            .build();
        Self {
            inner: ReqwestTransport::new(client),
            matcher: Arc::new(matcher),
            proxy_kind,
        }
    }

    fn effective_uri(req: &Request<Buffer>) -> Uri {
        let raw = req
            .extensions()
            .get::<HttpRedirect>()
            .and_then(|redirect| redirect.uri().original_uri().parse::<Uri>().ok())
            .unwrap_or_else(|| req.uri().clone());
        normalize_uri(&raw)
    }

    fn response_final_uri(resp: &Response<HttpBody>, fallback: &Uri) -> Uri {
        resp.extensions()
            .get::<HttpRedirect>()
            .and_then(|redirect| redirect.uri().original_uri().parse::<Uri>().ok())
            .map(|uri| normalize_uri(&uri))
            .unwrap_or_else(|| fallback.clone())
    }
}

/// Normalize a URI through `reqwest::Url` so non-canonical IPv4 forms
/// (`127.1`, `0x7f000001`, `2130706433`, `127.0.0.1.`) match `no_proxy` rules
/// identically to `reqwest`.
fn normalize_uri(uri: &Uri) -> Uri {
    reqwest::Url::parse(&uri.to_string())
        .ok()
        .and_then(|url| url.as_str().parse::<Uri>().ok())
        .unwrap_or_else(|| uri.clone())
}

/// Strip userinfo, query string (which may carry presigned signatures), and
/// fragment so the request URL can be safely attached to OpenDAL error context.
fn sanitized_url(uri: &Uri) -> String {
    if let Ok(mut url) = reqwest::Url::parse(&uri.to_string()) {
        let _ = url.set_username("");
        let _ = url.set_password(None);
        url.set_query(None);
        url.set_fragment(None);
        url.to_string()
    } else {
        let scheme = uri.scheme_str().unwrap_or("http");
        let host = uri.host().unwrap_or("<unknown>");
        match uri.port_u16() {
            Some(port) => format!("{scheme}://{host}:{port}"),
            None => format!("{scheme}://{host}"),
        }
    }
}

impl HttpTransport for ProxyTransport {
    async fn fetch(&self, req: Request<Buffer>) -> Result<Response<HttpBody>> {
        let original_uri = req.uri().clone();
        let effective_uri = Self::effective_uri(&req);

        match self.inner.fetch(req).await {
            Ok(resp) => {
                // Plaintext HTTP requests over an HTTP/HTTPS proxy return HTTP
                // 407 as a regular response rather than a connection error.
                // Check the final post-redirect URI (if any) so `http->https`
                // and `https->http` redirects or `no_proxy` boundaries are
                // classified accurately.
                let final_uri = Self::response_final_uri(&resp, &effective_uri);
                let final_is_proxied = self.matcher.intercept(&final_uri).is_some();
                let final_is_plaintext_http = final_uri.scheme() == Some(&Scheme::HTTP);
                if final_is_proxied
                    && self.proxy_kind.is_http_proxy()
                    && final_is_plaintext_http
                    && resp.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED
                {
                    return Err(Error::new(
                        ErrorKind::Unexpected,
                        ProxyErrorKind::AuthFailed.message(),
                    )
                    .with_operation("proxy::fetch")
                    .with_context("url", sanitized_url(&original_uri))
                    .set_permanent()
                    .set_source(ProxyError::new(ProxyErrorKind::AuthFailed, None)));
                }
                Ok(resp)
            }
            Err(err) => {
                let is_proxied = self.matcher.intercept(&effective_uri).is_some();
                if !is_proxied {
                    return Err(err);
                }
                let Some(req_err) = find_reqwest_error(&err) else {
                    return Err(err);
                };
                let target_is_plaintext_http = effective_uri.scheme() == Some(&Scheme::HTTP);
                let Some(kind) =
                    classify_reqwest_error(req_err, self.proxy_kind, target_is_plaintext_http)
                else {
                    return Err(err);
                };

                let was_temporary = err.is_temporary();
                let mut wrapped = Error::new(err.kind(), kind.message())
                    .with_operation("proxy::fetch")
                    .with_context("url", sanitized_url(&original_uri))
                    .set_source(ProxyError::new(kind, Some(Box::new(err))));
                wrapped = match kind {
                    ProxyErrorKind::AuthFailed => wrapped.set_permanent(),
                    _ => wrapped.with_temporary(was_temporary),
                };
                Err(wrapped)
            }
        }
    }
}

fn find_reqwest_error(err: &Error) -> Option<&reqwest::Error> {
    let mut cur: Option<&(dyn StdError + 'static)> = err.source();
    while let Some(source) = cur {
        if let Some(req_err) = source.downcast_ref::<reqwest::Error>() {
            return Some(req_err);
        }
        cur = source.source();
    }
    None
}
