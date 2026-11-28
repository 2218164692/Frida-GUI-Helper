//! Where CodeShare bytes come from (docs/ARCHITECTURE.md §4.9).
//!
//! One trait, two adapters: [`ReqwestTransport`] performs a real HTTPS request
//! with a deadline, a redirect limit, and a host allowlist, and
//! [`FakeHttpTransport`] answers from memory so every cache, pagination, and
//! trust test runs offline.
//!
//! The policy that matters is enforced twice on purpose. The transport refuses to
//! follow a redirect off the configured origin and caps the body while it is
//! still streaming; the client re-checks the final URL and the body size, so a
//! substituted or injected transport cannot bypass either rule.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::error::{AppError, ErrorCode};

/// Whole-request deadline, redirects included.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(15);

/// Connect deadline inside the whole-request deadline.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Redirects followed before the client gives up.
pub const MAX_REDIRECTS: usize = 5;

/// The reason string a redirect policy reports when the cap is hit.
///
/// It doubles as the marker [`classify_redirect`] looks for: `reqwest` reports
/// every redirect-policy refusal as one kind, so the reason decides whether the
/// cause was the cap or another origin.
const REDIRECT_LIMIT_MESSAGE: &str = "the redirect limit was exceeded";

/// One bounded HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Numeric status of the final response.
    pub status: u16,
    /// The URL that actually answered, after any redirects.
    pub url: String,
    /// The body, never larger than the limit the caller passed.
    pub body: Vec<u8>,
}

/// Why a request produced no usable response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// The deadline expired before the response completed.
    Timeout,
    /// The host name did not resolve.
    Dns,
    /// The TLS handshake or certificate check failed.
    Tls,
    /// The configured proxy refused the connection.
    Proxy,
    /// Any other transport failure.
    Network,
    /// The server answered with a non-success status.
    Status,
    /// The body exceeded the caller's limit.
    TooLarge,
    /// A redirect left the configured origin (scheme, host, or port).
    UntrustedRedirect,
    /// The redirect cap was reached on the configured origin.
    TooManyRedirects,
    /// The body was interrupted mid-read.
    Read,
    /// The body was not text the caller can parse.
    Decode,
}

/// A failed request, with the classification and the raw cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpFailure {
    /// What went wrong.
    pub kind: FailureKind,
    /// The HTTP status, when the server answered at all.
    pub status: Option<u16>,
    /// The raw cause, for the terminal and the bundle. Never shown alone.
    pub detail: String,
}

impl HttpFailure {
    /// Builds a failure with no status.
    #[must_use]
    pub fn new(kind: FailureKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            status: None,
            detail: detail.into(),
        }
    }

    /// A non-success HTTP status.
    #[must_use]
    pub fn status(code: u16) -> Self {
        Self {
            kind: FailureKind::Status,
            status: Some(code),
            detail: format!("HTTP {code}"),
        }
    }

    /// The deadline expired.
    #[must_use]
    pub fn timeout() -> Self {
        Self::new(FailureKind::Timeout, "the request deadline expired")
    }

    /// The body exceeded the limit.
    #[must_use]
    pub fn too_large(limit: usize) -> Self {
        Self::new(
            FailureKind::TooLarge,
            format!("the response exceeded {limit} bytes"),
        )
    }

    /// A response did not come from the configured origin.
    ///
    /// The origin is scheme, host, and effective port together, so a redirect
    /// that keeps the host but downgrades `https` to `http` or moves the port is
    /// refused with the same reason.
    #[must_use]
    pub fn untrusted_origin(actual: &str, expected: &str) -> Self {
        Self::new(
            FailureKind::UntrustedRedirect,
            format!("the response came from {actual}, not {expected}"),
        )
    }

    /// The explanation a user reads, which names what to check next.
    #[must_use]
    pub fn explain(&self) -> String {
        if let Some(status) = self.status {
            return match status {
                403 => "HTTP 403: CodeShare refused the request, which a proxy, a network policy, \
                        or bot protection causes"
                    .to_owned(),
                404 => "HTTP 404: the project no longer exists or its link changed".to_owned(),
                429 => "HTTP 429: too many requests, try again in a moment".to_owned(),
                code if code >= 500 => {
                    format!("HTTP {code}: CodeShare is temporarily unavailable")
                }
                code => format!("HTTP {code}: CodeShare answered with a non-success status"),
            };
        }

        match self.kind {
            FailureKind::Timeout => {
                "the connection timed out; check the network or the proxy".to_owned()
            }
            FailureKind::Dns => "the domain did not resolve; check DNS and connectivity".to_owned(),
            FailureKind::Tls => {
                "TLS verification failed; check the system clock, a proxy certificate, or HTTPS \
                 inspection"
                    .to_owned()
            }
            FailureKind::Proxy => "the system proxy refused the connection".to_owned(),
            FailureKind::TooLarge => self.detail.clone(),
            FailureKind::UntrustedRedirect => {
                "the request was redirected to an untrusted origin".to_owned()
            }
            FailureKind::TooManyRedirects => {
                "too many redirects; the origin may be behind a proxy or may have changed"
                    .to_owned()
            }
            FailureKind::Read => "the response body was interrupted".to_owned(),
            FailureKind::Decode => format!("the response could not be used: {}", self.detail),
            FailureKind::Status | FailureKind::Network => {
                format!("the network request failed: {}", self.detail)
            }
        }
    }
}

/// Fetches one document from CodeShare.
pub trait HttpTransport: Send + Sync {
    /// Performs a `GET` and returns at most `limit` bytes.
    ///
    /// The future is boxed rather than written as `async fn` because the client
    /// holds a `dyn HttpTransport`: an injected transport is the test seam, so
    /// object safety is a requirement, not a preference.
    fn get<'a>(
        &'a self,
        url: &'a str,
        accept: &'a str,
        limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, HttpFailure>> + Send + 'a>>;
}

/// The production adapter: `reqwest` over rustls, honouring the OS proxy.
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
    /// Builds a client pinned to the origin of `base_url`.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::CodeshareUnreachable`] when the origin is not a URL or the
    /// TLS backend cannot be initialised.
    pub fn new(base_url: &str) -> Result<Self, AppError> {
        let origin = reqwest::Url::parse(base_url).map_err(|error| {
            AppError::new(
                ErrorCode::CodeshareUnreachable,
                "The CodeShare origin is not a valid URL",
            )
            .with_detail(error.to_string())
        })?;
        let origin = normalized_origin(&origin).ok_or_else(|| {
            AppError::new(
                ErrorCode::CodeshareUnreachable,
                "The CodeShare origin has no host or port",
            )
        })?;

        let policy = reqwest::redirect::Policy::custom(move |attempt| {
            match redirect_refusal(attempt.previous().len(), attempt.url(), &origin) {
                Some(reason) => attempt.error(reason),
                None => attempt.follow(),
            }
        });

        let client = reqwest::Client::builder()
            .user_agent(concat!(
                "Frida-GUI-Helper/",
                env!("CARGO_PKG_VERSION"),
                " (CodeShare client)"
            ))
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_DEADLINE)
            .redirect(policy)
            .build()
            .map_err(|error| {
                AppError::new(
                    ErrorCode::CodeshareUnreachable,
                    "The CodeShare client could not be created",
                )
                .with_detail(error.to_string())
            })?;

        Ok(Self { client })
    }
}

/// A URL origin: scheme, lowercased host, and effective port.
///
/// Comparing the whole triple — never the host alone — is what stops a redirect
/// from downgrading `https` to `http` or from moving to another port on an
/// otherwise identical host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Origin {
    scheme: String,
    host: String,
    port: u16,
}

impl Origin {
    /// The origin as `scheme://host:port`, for a diagnostic detail.
    pub(crate) fn label(&self) -> String {
        format!("{}://{}:{}", self.scheme, self.host, self.port)
    }
}

/// The origin of `url`, or `None` when it has no host or no known port.
///
/// An unknown scheme without an explicit port yields `None`, which callers treat
/// as "not the configured origin": the check fails closed.
pub(crate) fn normalized_origin(url: &reqwest::Url) -> Option<Origin> {
    Some(Origin {
        scheme: url.scheme().to_ascii_lowercase(),
        host: url.host_str()?.to_ascii_lowercase(),
        port: url.port_or_known_default()?,
    })
}

/// Why a redirect must be refused, or `None` when it may be followed.
///
/// The cap is checked first, so reaching it on the configured origin is reported
/// as a redirect loop rather than as an untrusted origin — the two need different
/// advice, and conflating them hides a proxy that keeps bouncing the request.
fn redirect_refusal(previous: usize, url: &reqwest::Url, origin: &Origin) -> Option<String> {
    if previous >= MAX_REDIRECTS {
        return Some(REDIRECT_LIMIT_MESSAGE.to_owned());
    }
    if normalized_origin(url).as_ref() != Some(origin) {
        return Some(format!("redirected to an untrusted origin {url}"));
    }
    None
}

impl fmt::Debug for ReqwestTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ReqwestTransport")
    }
}

impl HttpTransport for ReqwestTransport {
    fn get<'a>(
        &'a self,
        url: &'a str,
        accept: &'a str,
        limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, HttpFailure>> + Send + 'a>> {
        Box::pin(async move {
            let response = self
                .client
                .get(url)
                .header(reqwest::header::ACCEPT, accept)
                .send()
                .await
                .map_err(classify_error)?;

            let status = response.status();
            let final_url = response.url().to_string();

            // A huge declared length is refused before a byte is buffered.
            if let Some(length) = response.content_length() {
                if length > limit as u64 {
                    return Err(HttpFailure::too_large(limit));
                }
            }

            if !status.is_success() {
                return Err(HttpFailure::status(status.as_u16()));
            }

            let mut response = response;
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(classify_error)? {
                if body.len() + chunk.len() > limit {
                    return Err(HttpFailure::too_large(limit));
                }
                body.extend_from_slice(&chunk);
            }

            Ok(HttpResponse {
                status: status.as_u16(),
                url: final_url,
                body,
            })
        })
    }
}

/// Maps a `reqwest` error onto the transport's classification.
fn classify_error(error: reqwest::Error) -> HttpFailure {
    let detail = error_detail(&error);

    let kind = if error.is_timeout() {
        FailureKind::Timeout
    } else if error.is_redirect() {
        classify_redirect(&detail)
    } else if error.is_decode() || error.is_body() {
        FailureKind::Read
    } else {
        classify_message(&detail)
    };

    HttpFailure::new(kind, detail)
}

/// The whole error chain, joined.
///
/// `reqwest` displays a redirect failure only as `error following redirect`; the
/// reason the policy supplied lives in the cause, so a classification that reads
/// the top-level message alone cannot tell a loop from a foreign origin.
fn error_detail(error: &reqwest::Error) -> String {
    use std::error::Error as _;

    let mut detail = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        detail.push_str(": ");
        detail.push_str(&cause.to_string());
        source = cause.source();
    }
    detail
}

/// Whether a redirect failure was the cap or a foreign origin.
fn classify_redirect(detail: &str) -> FailureKind {
    let lowered = detail.to_ascii_lowercase();
    if lowered.contains(REDIRECT_LIMIT_MESSAGE) {
        FailureKind::TooManyRedirects
    } else {
        FailureKind::UntrustedRedirect
    }
}

/// Classifies a transport error by the cause `reqwest` reports in its message.
///
/// `reqwest` exposes timeout, redirect, and body failures as predicates but
/// collapses DNS, TLS, and proxy failures into one connect error, so the cause
/// is read from the message and anything unrecognised stays a network failure.
fn classify_message(detail: &str) -> FailureKind {
    let lowered = detail.to_ascii_lowercase();

    if lowered.contains("certificate") || lowered.contains("tls") || lowered.contains("x509") {
        FailureKind::Tls
    } else if lowered.contains("dns")
        || lowered.contains("failed to lookup address")
        || lowered.contains("name or service not known")
    {
        FailureKind::Dns
    } else if lowered.contains("proxy") {
        FailureKind::Proxy
    } else {
        FailureKind::Network
    }
}

/// One recorded answer of the offline transport.
#[derive(Debug, Clone)]
enum Answer {
    Body {
        status: u16,
        url: Option<String>,
        body: Vec<u8>,
    },
    Failure(HttpFailure),
    Delayed {
        delay: Duration,
        body: Vec<u8>,
    },
}

/// An in-memory [`HttpTransport`] for tests.
///
/// A URL with no recorded answer fails instead of reaching the network, so a
/// test that forgets a fixture fails loudly rather than fetching CodeShare.
#[derive(Debug, Default)]
pub struct FakeHttpTransport {
    answers: Mutex<BTreeMap<String, Answer>>,
    calls: Mutex<Vec<String>>,
}

impl FakeHttpTransport {
    /// Creates a transport that serves nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Serves `body` for `url` with status 200.
    pub fn serve(&self, url: impl Into<String>, body: impl Into<Vec<u8>>) -> &Self {
        lock(&self.answers).insert(
            url.into(),
            Answer::Body {
                status: 200,
                url: None,
                body: body.into(),
            },
        );
        self
    }

    /// Serves an empty body with `status` for `url`.
    pub fn serve_status(&self, url: impl Into<String>, status: u16) -> &Self {
        lock(&self.answers).insert(
            url.into(),
            Answer::Body {
                status,
                url: None,
                body: Vec::new(),
            },
        );
        self
    }

    /// Serves `body` for `url` while reporting `final_url` as the answering URL,
    /// which is what a followed redirect looks like to the client.
    pub fn serve_from(
        &self,
        url: impl Into<String>,
        final_url: impl Into<String>,
        body: impl Into<Vec<u8>>,
    ) -> &Self {
        lock(&self.answers).insert(
            url.into(),
            Answer::Body {
                status: 200,
                url: Some(final_url.into()),
                body: body.into(),
            },
        );
        self
    }

    /// Answers `url` with a typed failure.
    pub fn fail(&self, url: impl Into<String>, failure: HttpFailure) -> &Self {
        lock(&self.answers).insert(url.into(), Answer::Failure(failure));
        self
    }

    /// Answers `url` with `body` after `delay`, so a deadline is observable.
    pub fn delay(
        &self,
        url: impl Into<String>,
        delay: Duration,
        body: impl Into<Vec<u8>>,
    ) -> &Self {
        lock(&self.answers).insert(
            url.into(),
            Answer::Delayed {
                delay,
                body: body.into(),
            },
        );
        self
    }

    /// Every URL requested so far, in call order.
    #[must_use]
    pub fn calls(&self) -> Vec<String> {
        lock(&self.calls).clone()
    }
}

impl HttpTransport for FakeHttpTransport {
    fn get<'a>(
        &'a self,
        url: &'a str,
        _accept: &'a str,
        limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, HttpFailure>> + Send + 'a>> {
        let answer = lock(&self.answers).get(url).cloned();
        lock(&self.calls).push(url.to_owned());

        Box::pin(async move {
            match answer {
                None => Err(HttpFailure::new(
                    FailureKind::Network,
                    format!("no recorded answer for {url}"),
                )),
                Some(Answer::Failure(failure)) => Err(failure),
                Some(Answer::Body {
                    status,
                    url: final_url,
                    body,
                }) => Ok(HttpResponse {
                    status,
                    url: final_url.unwrap_or_else(|| url.to_owned()),
                    body,
                }),
                Some(Answer::Delayed { delay, body }) => {
                    tokio::time::sleep(delay).await;
                    if body.len() > limit {
                        return Err(HttpFailure::too_large(limit));
                    }
                    Ok(HttpResponse {
                        status: 200,
                        url: url.to_owned(),
                        body,
                    })
                }
            }
        })
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explanations_name_the_next_thing_to_check() {
        assert!(HttpFailure::status(403).explain().contains("proxy"));
        assert!(HttpFailure::status(404).explain().contains("project"));
        assert!(HttpFailure::status(429).explain().contains("try again"));
        assert!(HttpFailure::status(503).explain().contains("temporarily"));
        assert!(HttpFailure::new(FailureKind::Dns, "x")
            .explain()
            .contains("DNS"));
        assert!(HttpFailure::timeout().explain().contains("timed out"));
        assert!(HttpFailure::too_large(1024).explain().contains("1024"));
        assert!(
            HttpFailure::untrusted_origin("https://evil.test/x", "https://codeshare.test:443")
                .explain()
                .contains("untrusted")
        );
    }

    #[test]
    fn transport_messages_are_classified_by_cause() {
        assert_eq!(
            classify_message("error sending request: dns error"),
            FailureKind::Dns
        );
        assert_eq!(
            classify_message("invalid peer certificate: UnknownIssuer"),
            FailureKind::Tls
        );
        assert_eq!(
            classify_message("proxy authentication required"),
            FailureKind::Proxy
        );
        assert_eq!(
            classify_message("connection reset by peer"),
            FailureKind::Network
        );
    }

    #[test]
    fn the_default_port_is_part_of_the_origin() {
        let origin = |value: &str| normalized_origin(&reqwest::Url::parse(value).expect("a URL"));

        assert_eq!(
            origin("https://codeshare.test/"),
            origin("https://CODESHARE.test:443/@a/b/")
        );
        assert_ne!(
            origin("https://codeshare.test/"),
            origin("http://codeshare.test/"),
            "a scheme downgrade is another origin"
        );
        assert_ne!(
            origin("https://codeshare.test/"),
            origin("https://codeshare.test:8443/"),
            "another port is another origin"
        );
        assert_ne!(
            origin("https://codeshare.test/"),
            origin("https://evil.test/")
        );
        assert_eq!(
            origin("data:text/plain,hi"),
            None,
            "an origin that cannot be pinned fails closed"
        );
    }

    #[test]
    fn a_redirect_is_followed_only_inside_the_exact_origin() {
        let origin =
            normalized_origin(&reqwest::Url::parse("https://codeshare.test/").expect("URL"))
                .expect("the origin parses");
        let url = |value: &str| reqwest::Url::parse(value).expect("a URL");

        assert_eq!(
            redirect_refusal(0, &url("https://codeshare.test/@a/b/"), &origin),
            None
        );
        assert_eq!(
            redirect_refusal(
                MAX_REDIRECTS - 1,
                &url("https://codeshare.test/@a/b/"),
                &origin
            ),
            None,
            "the cap is reached at MAX_REDIRECTS, not before"
        );

        for (target, expected) in [
            ("http://codeshare.test/@a/b/", "untrusted origin"),
            ("https://codeshare.test:8443/@a/b/", "untrusted origin"),
            ("https://evil.test/@a/b/", "untrusted origin"),
        ] {
            let reason = redirect_refusal(0, &url(target), &origin)
                .unwrap_or_else(|| panic!("{target} must be refused"));
            assert!(reason.contains(expected), "{target}: {reason}");
        }

        assert_eq!(
            redirect_refusal(MAX_REDIRECTS, &url("https://codeshare.test/@a/b/"), &origin)
                .as_deref(),
            Some(REDIRECT_LIMIT_MESSAGE),
            "the cap is reported as a loop, not as a foreign origin"
        );
    }

    #[test]
    fn a_refused_redirect_is_classified_by_reason() {
        assert_eq!(
            classify_redirect(REDIRECT_LIMIT_MESSAGE),
            FailureKind::TooManyRedirects
        );
        assert_eq!(
            classify_redirect("error following redirect: redirected to an untrusted origin                               https://evil.test/"),
            FailureKind::UntrustedRedirect
        );
    }

    #[test]
    fn the_two_redirect_failures_read_differently() {
        let limited = HttpFailure::new(FailureKind::TooManyRedirects, REDIRECT_LIMIT_MESSAGE);
        assert!(limited.explain().contains("too many redirects"));
        assert!(!limited.explain().contains("untrusted"));

        let untrusted =
            HttpFailure::untrusted_origin("http://codeshare.test/x", "https://codeshare.test:443");
        assert!(untrusted.explain().contains("untrusted origin"));
        assert!(!untrusted.explain().contains("too many"));
    }

    #[test]
    fn the_reqwest_adapter_refuses_a_base_url_without_an_origin() {
        assert!(ReqwestTransport::new("not a url").is_err());
        assert!(ReqwestTransport::new("data:text/plain,hi").is_err());
        assert!(
            ReqwestTransport::new("https://codeshare.test").is_ok(),
            "a valid origin builds a client without any network access"
        );
    }

    #[tokio::test]
    async fn the_fake_transport_serves_only_recorded_urls() {
        let transport = FakeHttpTransport::new();
        transport.serve("https://codeshare.test/browse", "<html></html>");
        transport.fail("https://codeshare.test/search/", HttpFailure::status(429));

        let served = transport
            .get("https://codeshare.test/browse", "text/html", 1024)
            .await
            .expect("the fixture is served");
        assert_eq!(served.status, 200);
        assert_eq!(served.body, b"<html></html>");

        let failed = transport
            .get("https://codeshare.test/search/", "text/html", 1024)
            .await
            .expect_err("the fixture fails");
        assert_eq!(failed.status, Some(429));

        let missing = transport
            .get("https://codeshare.test/other", "text/html", 1024)
            .await
            .expect_err("nothing is recorded");
        assert_eq!(missing.kind, FailureKind::Network);

        assert_eq!(transport.calls().len(), 3);
    }
}
