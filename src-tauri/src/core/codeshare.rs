//! `codeshare` — third-party scripts, reviewed before they run
//! (docs/ARCHITECTURE.md §4.9).
//!
//! CodeShare is community-hosted Frida scripts. Three calls cover the whole
//! workflow: [`CodeShare::search`] browses, [`CodeShare::project`] fetches a
//! source for review, and [`CodeShare::trust`] records that the user reviewed
//! exactly this source. The invariant that makes that safe is a fingerprint: a
//! project carries the SHA-256 of the bytes that were reviewed, and any edit
//! turns [`TrustState::Trusted`] into [`TrustState::Changed`] — before a run,
//! never after.
//!
//! Everything that can fail is explainable:
//!
//! - **Online first, cache second.** A transport failure, an HTTP error, a
//!   changed page layout, or a payload that fails validation all fall back to
//!   the on-disk copy, which comes back with a warning naming the cause and the
//!   cache timestamp. No cache is a typed `codeshare_unreachable` error, never an
//!   empty list that looks like "no results".
//! - **Bounded.** The query is capped at 120 characters, the page at 500, the
//!   body at 2 MiB, the source at 2 MiB, the deadline at 15 s, and a redirect
//!   may not leave the configured origin.
//! - **Injected I/O.** Every byte arrives through [`HttpTransport`], so every
//!   test here runs offline against [`FakeHttpTransport`].

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::core::storage::{TrustState, TrustStore};
use crate::error::{AppError, ErrorCode};

mod html;
#[cfg(test)]
mod tests;
mod transport;

pub use transport::{
    FailureKind, FakeHttpTransport, HttpFailure, HttpResponse, HttpTransport, ReqwestTransport,
    MAX_REDIRECTS, REQUEST_DEADLINE,
};

/// The public CodeShare origin.
pub const DEFAULT_BASE_URL: &str = "https://codeshare.frida.re";

/// Longest accepted search query, in characters.
pub const MAX_QUERY_CHARS: usize = 120;

/// Highest accepted page number.
pub const MAX_PAGE: u32 = 500;

/// Largest accepted list response (2 MiB).
pub const MAX_BROWSE_BYTES: usize = 2 * 1024 * 1024;

/// Largest accepted project source (2 MiB).
pub const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;

/// Largest accepted project response: the source plus its JSON envelope.
pub const MAX_PROJECT_BYTES: usize = MAX_SOURCE_BYTES + 512 * 1024;

/// Cached list files are named `search-<hash>.json`.
const SEARCH_CACHE_PREFIX: &str = "search";

/// Cached sources are named `project-<hash>.json`.
const PROJECT_CACHE_PREFIX: &str = "project";

const ACCEPT_HTML: &str = "text/html,application/xhtml+xml";

const ACCEPT_JSON: &str = "application/json";

/// Distinguishes temp files created inside one process.
static CACHE_SEQ: AtomicU64 = AtomicU64::new(0);

/// One project card from a browse or search page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectSummary {
    /// `owner/slug`, the identity the trust store keys on.
    pub reference: String,
    /// Project name.
    pub name: String,
    /// Short description.
    pub description: String,
    /// Author handle.
    pub owner: String,
    /// Project slug.
    pub slug: String,
    /// Hearts the page shows.
    pub likes: u32,
    /// Views as the page formats them (`12K`), not a number.
    pub views: String,
    /// Canonical project URL on the configured origin.
    pub url: String,
}

/// Where a result came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultSource {
    /// Fetched just now.
    Online,
    /// Read from the on-disk cache after an online failure.
    Cache,
}

/// One page of project cards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchResult {
    /// Projects in page order. Empty only when CodeShare reported no results.
    pub items: Vec<ProjectSummary>,
    /// The query that produced this page; empty for a plain browse.
    pub query: String,
    /// The page that was requested.
    pub page: u32,
    /// The last page CodeShare's pagination offers.
    pub total_pages: u32,
    /// Whether the list is live or cached.
    pub source: ResultSource,
    /// When the cached list was stored, for a cache result.
    pub cached_at: Option<String>,
    /// Why the cached list is shown, for a cache result.
    pub warning: Option<String>,
}

/// A project fetched for review, with its fingerprint and trust state.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedProject {
    /// `owner/slug`.
    pub reference: String,
    /// CodeShare's project id.
    pub id: String,
    /// Project name.
    pub name: String,
    /// Project description.
    pub description: String,
    /// Author handle.
    pub owner: String,
    /// Project slug.
    pub slug: String,
    /// Frida version the author targeted, as the author declared it.
    pub frida_version: String,
    /// Hearts the project has.
    pub likes: u32,
    /// The source that must be reviewed before it is run.
    pub source: String,
    /// Lowercase hex SHA-256 of `source`.
    pub fingerprint: String,
    /// Whether the user reviewed exactly these bytes.
    pub trust_state: TrustState,
    /// Canonical project URL.
    pub url: String,
    /// Whether the source is live or cached.
    pub origin: ResultSource,
    /// When the cached source was stored, for a cache result.
    pub cached_at: Option<String>,
    /// Redacted explanation of a degradation, if any.
    pub warning: Option<String>,
}

/// The CodeShare client.
pub struct CodeShare {
    transport: Arc<dyn HttpTransport>,
    trust: Arc<TrustStore>,
    cache_dir: PathBuf,
    base_url: String,
    /// Scheme, host, and effective port the client is pinned to. `None` when the
    /// base URL carried no usable origin, which refuses every response.
    origin: Option<transport::Origin>,
    deadline: Duration,
}

impl fmt::Debug for CodeShare {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CodeShare")
            .field("base_url", &self.base_url)
            .field("cache_dir", &self.cache_dir)
            .finish_non_exhaustive()
    }
}

impl CodeShare {
    /// Builds a client for the public CodeShare origin.
    #[must_use]
    pub fn new(
        transport: Arc<dyn HttpTransport>,
        trust: Arc<TrustStore>,
        cache_dir: impl Into<PathBuf>,
    ) -> Self {
        Self::at(DEFAULT_BASE_URL, transport, trust, cache_dir)
    }

    /// Builds a client for an explicit origin, for a mirror and for tests.
    #[must_use]
    pub fn at(
        base_url: &str,
        transport: Arc<dyn HttpTransport>,
        trust: Arc<TrustStore>,
        cache_dir: impl Into<PathBuf>,
    ) -> Self {
        let base_url = base_url.trim().trim_end_matches('/').to_owned();
        let origin = reqwest::Url::parse(&base_url)
            .ok()
            .and_then(|url| transport::normalized_origin(&url));

        Self {
            transport,
            trust,
            cache_dir: cache_dir.into(),
            base_url,
            origin,
            deadline: REQUEST_DEADLINE,
        }
    }

    /// Shrinks the whole-request deadline, so a test can observe it.
    #[must_use]
    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    /// Browses or searches CodeShare.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ParamsInvalid`] for a query over 120 characters or a page
    /// outside 1–500; [`ErrorCode::CodeshareUnreachable`] when the request and
    /// the cache both fail.
    pub async fn search(&self, query: &str, page: u32) -> Result<SearchResult, AppError> {
        let query = query.trim().to_owned();
        if query.chars().count() > MAX_QUERY_CHARS {
            return Err(AppError::new(
                ErrorCode::ParamsInvalid,
                format!("A CodeShare query may be at most {MAX_QUERY_CHARS} characters"),
            ));
        }
        if page == 0 || page > MAX_PAGE {
            return Err(AppError::new(
                ErrorCode::ParamsInvalid,
                format!("A CodeShare page must be between 1 and {MAX_PAGE}"),
            ));
        }

        let endpoint = self.browse_url(&query, page);
        match self.fetch_browse(&endpoint).await {
            Ok(browse) => {
                let cached = CachedSearch {
                    saved_at: timestamp_now(),
                    query: query.clone(),
                    page,
                    total_pages: browse.total_pages,
                    items: browse.items.clone(),
                };
                let warning = self
                    .write_cache(&self.search_cache_path(&query, page), &cached)
                    .err()
                    .map(|error| {
                        format!("The online list loaded but could not be cached: {error}")
                    });

                Ok(SearchResult {
                    items: browse.items,
                    query,
                    page,
                    total_pages: browse.total_pages,
                    source: ResultSource::Online,
                    cached_at: None,
                    warning,
                })
            }
            Err(failure) => self.cached_search(&query, page, &failure),
        }
    }

    /// Fetches one project's source for review.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ParamsInvalid`] for a reference that is not `author/slug`;
    /// [`ErrorCode::CodeshareUnreachable`] when the request and the cache both
    /// fail, or when the payload fails validation and no cache exists.
    pub async fn project(&self, reference: &str) -> Result<SharedProject, AppError> {
        let reference = require_reference(reference)?;
        let endpoint = format!("{}/api/project/{reference}/", self.base_url);

        match self.fetch_project(&endpoint, &reference).await {
            Ok(payload) => {
                let saved_at = timestamp_now();
                let warning = self
                    .write_cache(
                        &self.project_cache_path(&reference),
                        &CachedProject {
                            saved_at: saved_at.clone(),
                            data: payload.clone(),
                        },
                    )
                    .err()
                    .map(|error| format!("The source loaded but could not be cached: {error}"));

                Ok(self.finish_project(
                    &reference,
                    payload,
                    ResultSource::Online,
                    Some(saved_at),
                    warning,
                ))
            }
            Err(failure) => match self.read_project_cache(&reference) {
                Ok(cached) => Ok(self.finish_project(
                    &reference,
                    cached.data,
                    ResultSource::Cache,
                    Some(cached.saved_at.clone()),
                    Some(format!(
                        "CodeShare was unreachable ({}), so the cached source from {} is shown. \
                         Its fingerprint is still checked before a run.",
                        failure.explain(),
                        cached.saved_at
                    )),
                )),
                Err(cache) => Err(unreachable(
                    &format!("project {reference}"),
                    &failure,
                    &cache,
                )),
            },
        }
    }

    /// Records that the user reviewed `reference` at `fingerprint`.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ParamsInvalid`] for a malformed reference or fingerprint,
    /// [`ErrorCode::StorageIo`] when the trust record cannot be written.
    pub fn trust(&self, reference: &str, fingerprint: &str) -> Result<TrustState, AppError> {
        let reference = require_reference(reference)?;
        let fingerprint = require_fingerprint(fingerprint)?;

        self.trust.set(&reference, &fingerprint)?;
        Ok(TrustState::Trusted)
    }

    fn browse_url(&self, query: &str, page: u32) -> String {
        let mut url = if query.is_empty() {
            format!("{}/browse", self.base_url)
        } else {
            format!("{}/search/?query={}", self.base_url, encode_query(query))
        };

        if page > 1 {
            url.push_str(if query.is_empty() { "?" } else { "&" });
            url.push_str("page=");
            url.push_str(&page.to_string());
        }
        url
    }

    /// Fetches and parses one browse page, mapping a layout change to a failure.
    async fn fetch_browse(&self, endpoint: &str) -> Result<html::BrowsePage, HttpFailure> {
        let body = self
            .fetch_text(endpoint, ACCEPT_HTML, MAX_BROWSE_BYTES)
            .await?;

        html::parse(&body, &self.base_url)
            .map_err(|error| HttpFailure::new(FailureKind::Decode, error.message()))
    }

    async fn fetch_project(
        &self,
        endpoint: &str,
        reference: &str,
    ) -> Result<ProjectPayload, HttpFailure> {
        let body = self
            .fetch_text(endpoint, ACCEPT_JSON, MAX_PROJECT_BYTES)
            .await?;

        let payload: ProjectPayload = serde_json::from_str(&body).map_err(|error| {
            HttpFailure::new(
                FailureKind::Decode,
                format!("the project payload is not valid JSON: {error}"),
            )
        })?;

        validate_project(&payload, reference)
            .map_err(|error| HttpFailure::new(FailureKind::Decode, error))?;

        Ok(payload)
    }

    /// Fetches one document under the deadline, the size cap, and the allowlist.
    async fn fetch_text(
        &self,
        url: &str,
        accept: &str,
        limit: usize,
    ) -> Result<String, HttpFailure> {
        let response =
            match tokio::time::timeout(self.deadline, self.transport.get(url, accept, limit)).await
            {
                Err(_elapsed) => return Err(HttpFailure::timeout()),
                Ok(result) => result?,
            };

        // A transport that followed a redirect off-origin, or an injected one
        // that substituted the URL, is refused here as well as in the adapter.
        // The comparison covers scheme and port, so an `https` request cannot be
        // answered over `http`, or by another service on the same host.
        if !self.is_trusted(&response.url) {
            return Err(HttpFailure::untrusted_origin(
                &response.url,
                &self.origin_label(),
            ));
        }
        if !(200..300).contains(&response.status) {
            return Err(HttpFailure::status(response.status));
        }
        if response.body.len() > limit {
            return Err(HttpFailure::too_large(limit));
        }

        String::from_utf8(response.body).map_err(|error| {
            HttpFailure::new(
                FailureKind::Decode,
                format!("the response is not UTF-8: {error}"),
            )
        })
    }

    /// Whether `url` is the exact origin this client is pinned to.
    fn is_trusted(&self, url: &str) -> bool {
        let Some(expected) = &self.origin else {
            return false;
        };

        reqwest::Url::parse(url)
            .ok()
            .and_then(|url| transport::normalized_origin(&url))
            .as_ref()
            == Some(expected)
    }

    fn origin_label(&self) -> String {
        self.origin
            .as_ref()
            .map_or_else(|| self.base_url.clone(), transport::Origin::label)
    }

    fn cached_search(
        &self,
        query: &str,
        page: u32,
        failure: &HttpFailure,
    ) -> Result<SearchResult, AppError> {
        match self.read_search_cache(query, page) {
            Ok(cached) => Ok(SearchResult {
                items: cached.items,
                query: query.to_owned(),
                page,
                total_pages: cached.total_pages,
                source: ResultSource::Cache,
                cached_at: Some(cached.saved_at.clone()),
                warning: Some(format!(
                    "CodeShare was unreachable ({}), so the cached list from {} is shown.",
                    failure.explain(),
                    cached.saved_at
                )),
            }),
            Err(cache) => Err(unreachable("search", failure, &cache)),
        }
    }

    fn finish_project(
        &self,
        reference: &str,
        payload: ProjectPayload,
        origin: ResultSource,
        cached_at: Option<String>,
        warning: Option<String>,
    ) -> SharedProject {
        let fingerprint = fingerprint(&payload.source);
        let mut warning = warning;

        let (trust_state, trust_warning) = self.trust_state(reference, &fingerprint);
        if let Some(extra) = trust_warning {
            warning = Some(match warning {
                Some(existing) => format!("{existing} {extra}"),
                None => extra,
            });
        }

        SharedProject {
            reference: reference.to_owned(),
            id: payload.id,
            name: payload.project_name,
            description: payload.description,
            owner: payload.owner,
            slug: payload.slug,
            frida_version: payload.frida_version,
            likes: payload.likes,
            source: payload.source,
            fingerprint,
            trust_state,
            url: format!("{}/@{reference}/", self.base_url),
            origin,
            cached_at,
            warning,
        }
    }

    fn trust_state(&self, reference: &str, fingerprint: &str) -> (TrustState, Option<String>) {
        match self.trust.verify(reference, fingerprint) {
            Ok(TrustState::Changed) => (
                TrustState::Changed,
                Some(
                    "The source changed since you reviewed it; review the diff and confirm the \
                     new fingerprint before running it."
                        .to_owned(),
                ),
            ),
            Ok(state) => (state, None),
            Err(error) => (
                TrustState::New,
                Some(format!(
                    "The trust record could not be read, so this script is treated as unreviewed: \
                     {}",
                    error.message
                )),
            ),
        }
    }

    fn search_cache_path(&self, query: &str, page: u32) -> PathBuf {
        let key = format!("{query}\n{page}");
        self.cache_dir
            .join(format!("{SEARCH_CACHE_PREFIX}-{}.json", short_hash(&key)))
    }

    fn project_cache_path(&self, reference: &str) -> PathBuf {
        self.cache_dir.join(format!(
            "{PROJECT_CACHE_PREFIX}-{}.json",
            short_hash(reference)
        ))
    }

    fn read_search_cache(&self, query: &str, page: u32) -> Result<CachedSearch, String> {
        let cached: CachedSearch = read_cache(&self.search_cache_path(query, page))?;
        if cached.query != query || cached.page != page {
            return Err("the cached copy belongs to a different query".to_owned());
        }
        if cached.saved_at.is_empty() {
            return Err("the cached copy has no timestamp".to_owned());
        }
        Ok(cached)
    }

    fn read_project_cache(&self, reference: &str) -> Result<CachedProject, String> {
        let cached: CachedProject = read_cache(&self.project_cache_path(reference))?;
        if cached.saved_at.is_empty() {
            return Err("the cached copy has no timestamp".to_owned());
        }
        validate_project(&cached.data, reference)?;
        Ok(cached)
    }

    fn write_cache<T: Serialize>(&self, path: &Path, value: &T) -> Result<(), AppError> {
        fs::create_dir_all(&self.cache_dir)?;

        let bytes = serde_json::to_vec_pretty(value).map_err(|error| {
            AppError::internal("The CodeShare cache entry could not be serialised")
                .with_detail(error.to_string())
        })?;

        let temp = self.cache_dir.join(format!(
            ".codeshare-{}-{}.tmp",
            std::process::id(),
            CACHE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));

        if let Err(error) = fs::write(&temp, &bytes) {
            let _ = fs::remove_file(&temp);
            return Err(error.into());
        }
        if let Err(error) = fs::rename(&temp, path) {
            let _ = fs::remove_file(&temp);
            return Err(error.into());
        }
        Ok(())
    }
}

/// A browse page as it is stored on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CachedSearch {
    saved_at: String,
    query: String,
    page: u32,
    total_pages: u32,
    items: Vec<ProjectSummary>,
}

/// The project document CodeShare's API returns.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ProjectPayload {
    #[serde(default)]
    id: String,
    #[serde(default, rename = "project_name")]
    project_name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    owner: String,
    #[serde(default)]
    slug: String,
    #[serde(default, rename = "frida_version")]
    frida_version: String,
    #[serde(default)]
    likes: u32,
    #[serde(default)]
    source: String,
}

/// A project source as it is stored on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedProject {
    saved_at: String,
    data: ProjectPayload,
}

/// Validates a payload against the identity that was requested.
fn validate_project(payload: &ProjectPayload, expected: &str) -> Result<(), String> {
    let actual = format!("{}/{}", payload.owner, payload.slug);
    if actual != expected {
        return Err(format!(
            "the project identity does not match: requested {expected}, received {actual}"
        ));
    }
    if payload.project_name.trim().is_empty() {
        return Err("the project has no name".to_owned());
    }
    if payload.source.trim().is_empty() {
        return Err("the project has no source".to_owned());
    }
    if payload.source.len() > MAX_SOURCE_BYTES {
        return Err(format!(
            "the source exceeds the {MAX_SOURCE_BYTES} byte limit"
        ));
    }
    Ok(())
}

/// Normalises `@author/slug`, `author/slug`, and `author/slug/` to `author/slug`.
pub(super) fn normalize_reference(value: &str) -> Option<String> {
    let value = value.trim();
    let value = value.strip_prefix('@').unwrap_or(value);
    let value = value.trim_matches('/');

    let mut parts = value.split('/');
    let (Some(owner), Some(slug), None) = (parts.next(), parts.next(), parts.next()) else {
        return None;
    };

    let valid = |part: &str| {
        !part.is_empty()
            && part.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '_' | '.' | '-')
            })
    };
    if !valid(owner) || !valid(slug) {
        return None;
    }

    Some(format!("{owner}/{slug}"))
}

fn require_reference(value: &str) -> Result<String, AppError> {
    normalize_reference(value).ok_or_else(|| {
        AppError::new(
            ErrorCode::ParamsInvalid,
            "A CodeShare reference must be author/project-slug",
        )
    })
}

fn require_fingerprint(value: &str) -> Result<String, AppError> {
    let fingerprint = value.trim().to_ascii_lowercase();
    let valid = fingerprint.len() == 64 && fingerprint.chars().all(|c| c.is_ascii_hexdigit());

    if valid {
        Ok(fingerprint)
    } else {
        Err(AppError::new(
            ErrorCode::ParamsInvalid,
            "A CodeShare fingerprint must be 64 hexadecimal characters",
        ))
    }
}

/// Lowercase hex SHA-256 of a source.
fn fingerprint(source: &str) -> String {
    hex(&Sha256::digest(source.as_bytes()))
}

/// Twelve hex characters, enough to name a cache file without collisions.
fn short_hash(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    hex(&digest[..6])
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// Percent-encodes a query value, so a crafted query cannot add parameters.
fn encode_query(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());

    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(char::from(byte));
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }

    encoded
}

fn timestamp_now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn read_cache<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|error| format!("the cached copy is unreadable ({error})")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err("no cached copy exists".to_owned())
        }
        Err(error) => Err(format!("the cached copy could not be read ({error})")),
    }
}

/// The typed error a caller sees when neither the network nor the cache answered.
fn unreachable(action: &str, failure: &HttpFailure, cache: &str) -> AppError {
    AppError::new(
        ErrorCode::CodeshareUnreachable,
        format!("CodeShare {action} did not complete: {}", failure.explain()),
    )
    .with_detail(format!("transport: {}; cache: {cache}", failure.detail))
}
