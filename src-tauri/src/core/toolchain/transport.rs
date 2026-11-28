//! Where artifact bytes come from (docs/ARCHITECTURE.md §5.3 step 3).
//!
//! One trait, two adapters: [`ReqwestTransport`] streams a real HTTPS response,
//! [`FakeHttpTransport`] answers from memory so every cache and install test
//! runs offline. Nothing above this seam knows whether a byte crossed a socket.
//!
//! Proxy policy lives here because it is a transport concern: without an
//! explicit proxy the client keeps `reqwest`'s system-proxy behaviour
//! (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`), and an explicit proxy replaces it
//! for one client instance.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::error::{AppError, ErrorCode};

/// Bytes read from the response between two progress reports.
const CHUNK_BYTES: usize = 64 * 1024;

/// Connect deadline for one artifact request.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Whole-request deadline: a stalled mirror must not hold a job forever.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(600);

/// Redirects followed before the client gives up.
const MAX_REDIRECTS: usize = 5;

/// A byte source for managed artifacts.
pub trait HttpTransport: Send + Sync {
    /// Streams `url` into `sink`.
    ///
    /// `progress` is called with the bytes transferred so far and the declared
    /// total when the server sent one. A non-success status, a network failure,
    /// or a write failure is a typed [`AppError`]; the caller owns the partial
    /// file and removes it.
    fn download(
        &self,
        url: &str,
        sink: &mut dyn Write,
        progress: &mut dyn FnMut(u64, Option<u64>),
    ) -> Result<(), AppError>;
}

/// The production adapter: `reqwest` over rustls, so no OpenSSL is required on
/// any platform.
pub struct ReqwestTransport {
    client: reqwest::blocking::Client,
}

impl ReqwestTransport {
    /// Builds a client, honouring an explicit proxy when one is configured.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DownloadFailed`] when the proxy URL or the TLS backend
    /// cannot be initialised.
    pub fn new(proxy_url: Option<&str>) -> Result<Self, AppError> {
        let user_agent = concat!("Frida-GUI-Helper/", env!("CARGO_PKG_VERSION"));
        let mut builder = reqwest::blocking::Client::builder()
            .user_agent(user_agent)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::limited(MAX_REDIRECTS));

        if let Some(proxy) = proxy_url.map(str::trim).filter(|value| !value.is_empty()) {
            let proxy = reqwest::Proxy::all(proxy).map_err(|error| {
                AppError::new(
                    ErrorCode::DownloadFailed,
                    "The configured download proxy is not a valid URL",
                )
                .with_detail(error.to_string())
            })?;
            builder = builder.proxy(proxy);
        }

        builder
            .build()
            .map(|client| Self { client })
            .map_err(|error| {
                AppError::new(
                    ErrorCode::DownloadFailed,
                    "The download client could not be created",
                )
                .with_detail(error.to_string())
            })
    }
}

impl HttpTransport for ReqwestTransport {
    fn download(
        &self,
        url: &str,
        sink: &mut dyn Write,
        progress: &mut dyn FnMut(u64, Option<u64>),
    ) -> Result<(), AppError> {
        let mut response = self
            .client
            .get(url)
            // The published digest covers the exact uploaded bytes, so no
            // content encoding may be applied on the way in.
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .send()
            .map_err(|error| transport_failure(&error))
            .and_then(|response| {
                if response.status().is_success() {
                    Ok(response)
                } else {
                    Err(transport_failure(format_args!(
                        "the server answered HTTP {}",
                        response.status()
                    )))
                }
            })?;

        let total = response.content_length();
        let mut downloaded = 0_u64;
        let mut buffer = vec![0_u8; CHUNK_BYTES];

        progress(0, total);

        loop {
            let read = response
                .read(&mut buffer)
                .map_err(|error| transport_failure(&error))?;
            if read == 0 {
                break;
            }
            sink.write_all(&buffer[..read])
                .map_err(|error| transport_failure(&error))?;
            downloaded += read as u64;
            progress(downloaded, total);
        }

        sink.flush().map_err(|error| transport_failure(&error))?;
        Ok(())
    }
}

impl fmt::Debug for ReqwestTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ReqwestTransport")
    }
}

/// Turns an unexpected transport failure into the retryable envelope the
/// workbench shows.
fn transport_failure(detail: impl fmt::Display) -> AppError {
    AppError::new(ErrorCode::DownloadFailed, "The download did not complete")
        .with_detail(detail.to_string())
}

/// One recorded answer of the offline transport.
#[derive(Debug, Clone)]
enum FakeResponse {
    /// Bytes to serve, chunked so progress steps are observable.
    Bytes(Vec<u8>),
    /// A typed failure, e.g. a 404 or an aborted transfer.
    Failure { code: ErrorCode, message: String },
}

/// An in-memory [`HttpTransport`] for tests and offline previews.
///
/// A request to a URL with no recorded answer fails with
/// [`ErrorCode::DownloadFailed`] instead of reaching the network, so a test that
/// forgets a fixture fails loudly rather than downloading from GitHub.
#[derive(Debug)]
pub struct FakeHttpTransport {
    responses: Mutex<BTreeMap<String, FakeResponse>>,
    calls: Mutex<Vec<String>>,
    chunk_bytes: usize,
}

impl FakeHttpTransport {
    /// Creates a transport that serves nothing.
    #[must_use]
    pub fn new() -> Self {
        Self {
            responses: Mutex::new(BTreeMap::new()),
            calls: Mutex::new(Vec::new()),
            chunk_bytes: 32,
        }
    }

    /// Serves `bytes` for `url`.
    pub fn serve(&self, url: impl Into<String>, bytes: impl Into<Vec<u8>>) {
        self.lock(&self.responses)
            .insert(url.into(), FakeResponse::Bytes(bytes.into()));
    }

    /// Records a typed failure for `url`.
    pub fn fail(&self, url: impl Into<String>, code: ErrorCode, message: impl Into<String>) {
        self.lock(&self.responses).insert(
            url.into(),
            FakeResponse::Failure {
                code,
                message: message.into(),
            },
        );
    }

    /// Every URL requested, in order.
    #[must_use]
    pub fn calls(&self) -> Vec<String> {
        self.lock(&self.calls).clone()
    }

    /// How many requests were made.
    #[must_use]
    pub fn call_count(&self) -> usize {
        self.lock(&self.calls).len()
    }

    fn lock<'a, T>(&self, mutex: &'a Mutex<T>) -> MutexGuard<'a, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for FakeHttpTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpTransport for FakeHttpTransport {
    fn download(
        &self,
        url: &str,
        sink: &mut dyn Write,
        progress: &mut dyn FnMut(u64, Option<u64>),
    ) -> Result<(), AppError> {
        self.lock(&self.calls).push(url.to_owned());

        let response = self.lock(&self.responses).get(url).cloned();
        match response {
            Some(FakeResponse::Bytes(bytes)) => {
                let total = bytes.len() as u64;
                progress(0, Some(total));
                let mut written = 0_u64;
                for chunk in bytes.chunks(self.chunk_bytes.max(1)) {
                    sink.write_all(chunk)?;
                    written += chunk.len() as u64;
                    progress(written, Some(total));
                }
                Ok(())
            }
            Some(FakeResponse::Failure { code, message }) => {
                Err(AppError::new(code, message).with_detail(format!("offline transport: {url}")))
            }
            None => Err(
                AppError::new(ErrorCode::DownloadFailed, "The download did not complete")
                    .with_detail(format!("no offline answer is registered for {url}")),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fake_serves_registered_bytes_and_reports_progress() {
        let transport = FakeHttpTransport::new();
        transport.serve("https://mirror/frida.xz", vec![7_u8; 64]);
        let mut served = Vec::new();
        let mut steps = Vec::new();

        transport
            .download(
                "https://mirror/frida.xz",
                &mut served,
                &mut |done, total| {
                    steps.push((done, total));
                },
            )
            .expect("the registered answer is served");

        assert_eq!(served.len(), 64);
        assert_eq!(steps.first(), Some(&(0, Some(64))));
        assert_eq!(steps.last(), Some(&(64, Some(64))));
        assert!(
            steps.iter().any(|(done, _)| *done == 32),
            "chunked progress"
        );
        assert_eq!(transport.calls(), ["https://mirror/frida.xz"]);
    }

    #[test]
    fn an_unregistered_url_fails_instead_of_reaching_the_network() {
        let transport = FakeHttpTransport::new();
        let mut served = Vec::new();

        let error = transport
            .download("https://example.invalid/x", &mut served, &mut |_, _| {})
            .expect_err("no fixture means no bytes");

        assert_eq!(error.code, ErrorCode::DownloadFailed);
        assert_eq!(transport.call_count(), 1);
    }

    #[test]
    fn a_recorded_failure_keeps_its_code() {
        let transport = FakeHttpTransport::new();
        transport.fail("https://mirror/x", ErrorCode::ChecksumMismatch, "bad");

        let error = transport
            .download("https://mirror/x", &mut Vec::new(), &mut |_, _| {})
            .expect_err("the recorded failure wins");

        assert_eq!(error.code, ErrorCode::ChecksumMismatch);
    }
}
