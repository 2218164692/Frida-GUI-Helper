//! Behaviour of the CodeShare client, entirely offline: every byte comes from
//! [`FakeHttpTransport`] and every file lives under a [`FakePlatform`] root.
//!
//! The tests follow the workflow a user performs — browse, review, trust, run
//! again — and each degradation the product promises: a cache fallback with a
//! warning, a typed error when there is no cache, a refused redirect, a refused
//! oversized payload, and a trust state that changes when the source does.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

use super::*;
use crate::core::storage::{TrustState, TrustStore};
use crate::error::ErrorCode;
use crate::platform::fake::FakePlatform;
use crate::platform::Platform;

const BASE: &str = "https://codeshare.test";

/// The reviewed source fixtures, so a fingerprint assertion is a literal.
const SOURCE_ONE: &str = "console.log('one');";
const SOURCE_ONE_SHA256: &str = "7dfca4610ba47e7b447ebbbaf78ab5d171484607f7a8fd66a9143cad086729f1";
const SOURCE_TWO: &str = "console.log('two');";

struct Fixture {
    share: CodeShare,
    transport: Arc<FakeHttpTransport>,
    cache_dir: PathBuf,
    platform: Arc<FakePlatform>,
}

fn fixture() -> Fixture {
    let platform = Arc::new(FakePlatform::new());
    let trust = Arc::new(TrustStore::open(platform.clone()).expect("the trust store opens"));
    let cache_dir = platform.cache_dir().expect("cache dir").join("codeshare");
    let transport = Arc::new(FakeHttpTransport::new());
    let share = CodeShare::at(BASE, transport.clone(), trust, cache_dir.clone());

    Fixture {
        share,
        transport,
        cache_dir,
        platform,
    }
}

fn browse_url(query: &str, page: u32) -> String {
    let mut url = if query.is_empty() {
        format!("{BASE}/browse")
    } else {
        format!("{BASE}/search/?query={query}")
    };
    if page > 1 {
        url.push_str(if query.is_empty() { "?" } else { "&" });
        url.push_str(&format!("page={page}"));
    }
    url
}

fn project_url(reference: &str) -> String {
    format!("{BASE}/api/project/{reference}/")
}

fn browse_page() -> &'static str {
    r#"<!doctype html><html><body>
    <article>
      <h2><a href="/@alice/demo-hook/">Demo Hook</a></h2>
      <h3>12 | 3K</h3>
      <p>First fixture</p>
    </article>
    <article>
      <h2><a href="https://codeshare.test/@bob/ssl-pinning/">SSL Pinning</a></h2>
      <h3>3 | 900</h3>
      <p>Second fixture</p>
    </article>
    <nav><a href="?page=2">2</a><a href="?page=9">9</a></nav>
    </body></html>"#
}

fn project_json(source: &str) -> String {
    json!({
        "id": "42",
        "project_name": "Demo Hook",
        "description": "A demo project",
        "owner": "alice",
        "slug": "demo",
        "frida_version": "17.2.0",
        "likes": 7,
        "source": source,
    })
    .to_string()
}

fn cache_entries(directory: &PathBuf) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };

    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn a_live_search_parses_the_page_and_caches_it() {
    let fixture = fixture();
    fixture
        .transport
        .serve(browse_url("demo", 1), browse_page());

    let result = fixture
        .share
        .search("  demo  ", 1)
        .await
        .expect("the live page is served");

    assert_eq!(result.query, "demo");
    assert_eq!(result.page, 1);
    assert_eq!(result.source, ResultSource::Online);
    assert_eq!(result.cached_at, None);
    assert_eq!(result.warning, None);
    assert_eq!(result.total_pages, 9);
    assert_eq!(result.items.len(), 2);
    assert_eq!(result.items[0].reference, "alice/demo-hook");
    assert_eq!(result.items[0].name, "Demo Hook");
    assert_eq!(result.items[0].likes, 12);
    assert_eq!(result.items[0].views, "3K");
    assert_eq!(result.items[1].reference, "bob/ssl-pinning");

    let names = cache_entries(&fixture.cache_dir);
    assert_eq!(names.len(), 1, "the list is cached: {names:?}");
    assert!(names[0].starts_with("search-") && names[0].ends_with(".json"));
}

#[tokio::test]
async fn a_plain_browse_and_a_second_page_use_the_documented_urls() {
    let fixture = fixture();
    fixture.transport.serve(browse_url("", 1), browse_page());
    fixture.transport.serve(browse_url("", 2), browse_page());

    let first = fixture.share.search("", 1).await.expect("browse page one");
    assert!(first.query.is_empty());
    let second = fixture.share.search("", 2).await.expect("browse page two");
    assert_eq!(second.page, 2);

    assert_eq!(
        fixture.transport.calls(),
        [format!("{BASE}/browse"), format!("{BASE}/browse?page=2")]
    );
}

#[tokio::test]
async fn no_results_is_an_empty_page_not_an_error() {
    let fixture = fixture();
    fixture.transport.serve(
        browse_url("missing", 3),
        r#"<html><body><article><h2>No results found for "missing"</h2>
        <p>Try a different search term.</p></article></body></html>"#,
    );

    let result = fixture
        .share
        .search("missing", 3)
        .await
        .expect("an empty result is an answer");

    assert!(result.items.is_empty());
    assert_eq!(result.total_pages, 1);
    assert_eq!(result.source, ResultSource::Online);
    assert_eq!(result.warning, None);
}

#[tokio::test]
async fn an_out_of_range_request_is_refused_before_any_network_call() {
    let fixture = fixture();
    let long_query = "x".repeat(MAX_QUERY_CHARS + 1);

    let error = fixture
        .share
        .search(&long_query, 1)
        .await
        .expect_err("a long query is refused");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);

    for page in [0, MAX_PAGE + 1] {
        let error = fixture
            .share
            .search("demo", page)
            .await
            .expect_err("an out-of-range page is refused");
        assert_eq!(error.code, ErrorCode::ParamsInvalid);
    }

    assert!(
        fixture.transport.calls().is_empty(),
        "validation must not reach the transport"
    );
}

#[tokio::test]
async fn a_network_failure_falls_back_to_the_cached_list_with_a_warning() {
    let fixture = fixture();
    let url = browse_url("demo", 1);
    fixture.transport.serve(&url, browse_page());

    fixture
        .share
        .search("demo", 1)
        .await
        .expect("the first search");
    fixture.transport.fail(
        &url,
        HttpFailure::new(FailureKind::Network, "connection reset by peer"),
    );

    let cached = fixture
        .share
        .search("demo", 1)
        .await
        .expect("the cache answers");

    assert_eq!(cached.source, ResultSource::Cache);
    assert_eq!(cached.items.len(), 2);
    assert_eq!(cached.total_pages, 9);
    assert!(cached
        .cached_at
        .as_deref()
        .expect("timestamp")
        .ends_with('Z'));

    let warning = cached.warning.expect("a warning explains the fallback");
    assert!(warning.contains("unreachable"), "{warning}");
    assert!(warning.contains("cached"), "{warning}");
    assert!(warning.contains("connection reset"), "{warning}");
}

#[tokio::test]
async fn without_a_cache_a_network_failure_is_a_typed_error() {
    let fixture = fixture();
    fixture.transport.fail(
        browse_url("demo", 1),
        HttpFailure::new(FailureKind::Network, "connection reset by peer"),
    );

    let error = fixture
        .share
        .search("demo", 1)
        .await
        .expect_err("nothing can answer");

    assert_eq!(error.code, ErrorCode::CodeshareUnreachable);
    assert!(error.retryable);
    assert!(error.message.contains("network request failed"), "{error}");
    assert!(
        error
            .detail
            .as_deref()
            .expect("detail")
            .contains("no cached copy"),
        "{error:?}"
    );
}

#[tokio::test]
async fn an_http_error_without_a_cache_names_the_status() {
    let fixture = fixture();
    fixture.transport.serve_status(browse_url("demo", 1), 429);

    let error = fixture
        .share
        .search("demo", 1)
        .await
        .expect_err("a rate limit is an error without a cache");

    assert!(error.message.contains("HTTP 429"), "{error}");
    assert!(error.message.contains("try again"), "{error}");
}

#[tokio::test]
async fn an_unrecognised_layout_falls_back_to_the_cache() {
    let fixture = fixture();
    let url = browse_url("demo", 1);
    fixture.transport.serve(&url, browse_page());
    fixture
        .share
        .search("demo", 1)
        .await
        .expect("the first search");

    fixture
        .transport
        .serve(&url, "<html><body><h1>maintenance</h1></body></html>");

    let cached = fixture
        .share
        .search("demo", 1)
        .await
        .expect("the cache answers a layout change");

    assert_eq!(cached.source, ResultSource::Cache);
    let warning = cached.warning.expect("a warning names the cause");
    assert!(warning.contains("layout may have changed"), "{warning}");
}

#[tokio::test]
async fn a_redirect_off_the_origin_is_rejected_and_the_cache_answers() {
    let fixture = fixture();
    let url = browse_url("demo", 1);
    fixture.transport.serve(&url, browse_page());
    fixture
        .share
        .search("demo", 1)
        .await
        .expect("the first search");

    fixture
        .transport
        .serve_from(&url, "https://evil.test/@alice/demo-hook/", browse_page());

    let cached = fixture
        .share
        .search("demo", 1)
        .await
        .expect("the cache answers");
    let warning = cached.warning.expect("a warning explains the refusal");
    assert!(warning.contains("untrusted origin"), "{warning}");
}

#[tokio::test]
async fn a_redirect_off_the_origin_without_a_cache_names_the_host() {
    let fixture = fixture();
    fixture.transport.serve_from(
        browse_url("demo", 1),
        "https://evil.test/@alice/demo-hook/",
        browse_page(),
    );

    let error = fixture
        .share
        .search("demo", 1)
        .await
        .expect_err("an off-origin answer is refused");

    assert_eq!(error.code, ErrorCode::CodeshareUnreachable);
    assert!(error.message.contains("untrusted origin"), "{error}");
    assert!(
        error
            .detail
            .as_deref()
            .expect("detail")
            .contains("evil.test"),
        "{error:?}"
    );
}

#[tokio::test]
async fn an_https_to_http_downgrade_on_the_same_host_is_rejected() {
    let fixture = fixture();
    fixture.transport.serve_from(
        browse_url("demo", 1),
        "http://codeshare.test/@alice/demo-hook/",
        browse_page(),
    );

    let error = fixture
        .share
        .search("demo", 1)
        .await
        .expect_err("a scheme downgrade is not the configured origin");

    assert_eq!(error.code, ErrorCode::CodeshareUnreachable);
    assert!(error.message.contains("untrusted origin"), "{error}");
    let detail = error.detail.as_deref().expect("detail");
    assert!(detail.contains("http://codeshare.test"), "{detail}");
    assert!(detail.contains("https://codeshare.test:443"), "{detail}");
}

#[tokio::test]
async fn a_port_change_on_the_same_host_is_rejected() {
    let fixture = fixture();
    fixture.transport.serve_from(
        browse_url("demo", 1),
        "https://codeshare.test:8443/@alice/demo-hook/",
        browse_page(),
    );

    let error = fixture
        .share
        .search("demo", 1)
        .await
        .expect_err("another port is not the configured origin");

    assert!(error.message.contains("untrusted origin"), "{error}");
    assert!(
        error.detail.as_deref().expect("detail").contains("8443"),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_downgrade_falls_back_to_the_cache_like_any_other_refusal() {
    let fixture = fixture();
    let url = browse_url("demo", 1);
    fixture.transport.serve(&url, browse_page());
    fixture
        .share
        .search("demo", 1)
        .await
        .expect("the first search");

    fixture.transport.serve_from(
        &url,
        "http://codeshare.test/@alice/demo-hook/",
        browse_page(),
    );

    let cached = fixture
        .share
        .search("demo", 1)
        .await
        .expect("the cache answers");
    assert_eq!(cached.source, ResultSource::Cache);
    assert!(cached
        .warning
        .expect("warning")
        .contains("untrusted origin"));
}

#[tokio::test]
async fn the_request_deadline_is_enforced() {
    let fixture = fixture();
    let share = fixture.share.with_deadline(Duration::from_millis(20));
    fixture.transport.delay(
        browse_url("demo", 1),
        Duration::from_secs(30),
        browse_page(),
    );

    let error = share
        .search("demo", 1)
        .await
        .expect_err("a stalled response cannot hang the caller");

    assert!(error.message.contains("timed out"), "{error}");
    assert_eq!(error.code, ErrorCode::CodeshareUnreachable);
}

#[tokio::test]
async fn a_project_fetch_reports_the_source_its_fingerprint_and_an_unreviewed_state() {
    let fixture = fixture();
    fixture
        .transport
        .serve(project_url("alice/demo"), project_json(SOURCE_ONE));

    let project = fixture
        .share
        .project("@alice/demo/")
        .await
        .expect("the project is served");

    assert_eq!(project.reference, "alice/demo");
    assert_eq!(project.name, "Demo Hook");
    assert_eq!(project.description, "A demo project");
    assert_eq!(project.frida_version, "17.2.0");
    assert_eq!(project.likes, 7);
    assert_eq!(project.source, SOURCE_ONE);
    assert_eq!(project.fingerprint, SOURCE_ONE_SHA256);
    assert_eq!(project.trust_state, TrustState::New);
    assert_eq!(project.origin, ResultSource::Online);
    assert_eq!(project.url, "https://codeshare.test/@alice/demo/");
    assert!(project.cached_at.is_some());

    let names = cache_entries(&fixture.cache_dir);
    assert!(names.iter().any(|name| name.starts_with("project-")));
}

#[tokio::test]
async fn a_project_whose_identity_does_not_match_is_rejected() {
    let fixture = fixture();
    let mut payload: serde_json::Value =
        serde_json::from_str(&project_json(SOURCE_ONE)).expect("fixture JSON");
    payload["slug"] = json!("something-else");
    fixture
        .transport
        .serve(project_url("alice/demo"), payload.to_string());

    let error = fixture
        .share
        .project("alice/demo")
        .await
        .expect_err("a mismatched identity is refused");

    assert_eq!(error.code, ErrorCode::CodeshareUnreachable);
    assert!(error.message.contains("identity does not match"), "{error}");
    assert!(
        cache_entries(&fixture.cache_dir).is_empty(),
        "a refused payload is never cached"
    );
}

#[tokio::test]
async fn a_source_over_two_mebibytes_is_rejected() {
    let fixture = fixture();
    let source = "a".repeat(MAX_SOURCE_BYTES + 1);
    fixture
        .transport
        .serve(project_url("alice/demo"), project_json(&source));

    let error = fixture
        .share
        .project("alice/demo")
        .await
        .expect_err("an oversized source is refused");

    assert!(error.message.contains("exceeds"), "{error}");
}

#[tokio::test]
async fn a_response_over_the_transport_cap_is_rejected() {
    let fixture = fixture();
    fixture
        .transport
        .serve(project_url("alice/demo"), vec![b'a'; MAX_PROJECT_BYTES + 1]);

    let error = fixture
        .share
        .project("alice/demo")
        .await
        .expect_err("an oversized response is refused");

    assert_eq!(error.code, ErrorCode::CodeshareUnreachable);
    assert!(
        error.message.contains(&MAX_PROJECT_BYTES.to_string()),
        "{}",
        error.message
    );
}

#[tokio::test]
async fn an_invalid_reference_never_reaches_the_network() {
    let fixture = fixture();

    for reference in [
        "",
        "alice",
        "alice/demo/extra",
        "../etc/passwd",
        "alice/demo?x=1",
    ] {
        let error = fixture
            .share
            .project(reference)
            .await
            .expect_err("an invalid reference is refused");
        assert_eq!(error.code, ErrorCode::ParamsInvalid, "{reference:?}");
    }

    assert!(fixture.transport.calls().is_empty());
}

#[tokio::test]
async fn a_project_falls_back_to_the_cached_source_offline() {
    let fixture = fixture();
    let url = project_url("alice/demo");
    fixture.transport.serve(&url, project_json(SOURCE_ONE));
    fixture
        .share
        .project("alice/demo")
        .await
        .expect("the first fetch");

    fixture.transport.fail(
        &url,
        HttpFailure::new(FailureKind::Dns, "dns error: failed to lookup address"),
    );

    let cached = fixture
        .share
        .project("alice/demo")
        .await
        .expect("the cache answers");

    assert_eq!(cached.origin, ResultSource::Cache);
    assert_eq!(cached.source, SOURCE_ONE);
    assert_eq!(cached.fingerprint, SOURCE_ONE_SHA256);
    let warning = cached.warning.expect("a warning explains the fallback");
    assert!(warning.contains("cached source"), "{warning}");
    assert!(warning.contains("did not resolve"), "{warning}");
}

#[tokio::test]
async fn a_project_without_a_cache_offline_is_a_typed_error() {
    let fixture = fixture();
    fixture
        .transport
        .fail(project_url("alice/demo"), HttpFailure::status(404));

    let error = fixture
        .share
        .project("alice/demo")
        .await
        .expect_err("nothing can answer");

    assert_eq!(error.code, ErrorCode::CodeshareUnreachable);
    assert!(error.message.contains("HTTP 404"), "{error}");
    assert!(error.message.contains("no longer exists"), "{error}");
    assert!(
        error
            .detail
            .as_deref()
            .expect("detail")
            .contains("no cached copy"),
        "{error:?}"
    );
}

#[tokio::test]
async fn review_then_source_edit_moves_trust_from_new_to_trusted_to_changed() {
    let fixture = fixture();
    let url = project_url("alice/demo");
    fixture.transport.serve(&url, project_json(SOURCE_ONE));

    let unreviewed = fixture
        .share
        .project("alice/demo")
        .await
        .expect("the first review");
    assert_eq!(unreviewed.trust_state, TrustState::New);
    assert_eq!(unreviewed.warning, None);

    let state = fixture
        .share
        .trust("alice/demo", &unreviewed.fingerprint.to_uppercase())
        .expect("the fingerprint is recorded");
    assert_eq!(state, TrustState::Trusted);

    let trusted = fixture
        .share
        .project("alice/demo")
        .await
        .expect("the second review");
    assert_eq!(trusted.trust_state, TrustState::Trusted);
    assert_eq!(trusted.warning, None);

    fixture.transport.serve(&url, project_json(SOURCE_TWO));
    let changed = fixture
        .share
        .project("alice/demo")
        .await
        .expect("the third review");
    assert_eq!(changed.trust_state, TrustState::Changed);
    assert_ne!(changed.fingerprint, SOURCE_ONE_SHA256);
    assert!(changed
        .warning
        .expect("a warning names the change")
        .contains("changed"));
}

#[tokio::test]
async fn refusing_an_edited_source_restores_trust_only_for_the_new_bytes() {
    let fixture = fixture();
    let url = project_url("alice/demo");
    fixture.transport.serve(&url, project_json(SOURCE_ONE));
    let reviewed = fixture.share.project("alice/demo").await.expect("reviewed");
    fixture
        .share
        .trust("alice/demo", &reviewed.fingerprint)
        .expect("trusted");

    // The user re-reviews the edited source and confirms it.
    fixture.transport.serve(&url, project_json(SOURCE_TWO));
    let edited = fixture.share.project("alice/demo").await.expect("edited");
    assert_eq!(edited.trust_state, TrustState::Changed);
    fixture
        .share
        .trust("alice/demo", &edited.fingerprint)
        .expect("trusted again");

    let confirmed = fixture
        .share
        .project("alice/demo")
        .await
        .expect("confirmed");
    assert_eq!(confirmed.trust_state, TrustState::Trusted);
    assert_eq!(confirmed.source, SOURCE_TWO);
}

#[tokio::test]
async fn a_malformed_fingerprint_or_reference_is_refused() {
    let fixture = fixture();
    let good = SOURCE_ONE_SHA256;

    for (reference, fingerprint) in [
        ("alice/demo", "abc"),
        ("alice/demo", &"z".repeat(64)),
        ("alice", good),
        ("alice/demo/extra", good),
    ] {
        let error = fixture
            .share
            .trust(reference, fingerprint)
            .expect_err("invalid input is refused");
        assert_eq!(
            error.code,
            ErrorCode::ParamsInvalid,
            "{reference} {fingerprint}"
        );
    }
}

#[tokio::test]
async fn the_platform_root_outlives_the_fixture_for_the_trust_file() {
    let fixture = fixture();
    let path = fixture
        .platform
        .config_dir()
        .expect("config dir")
        .join("codeshare-trust.json");

    fixture
        .share
        .trust("alice/demo", SOURCE_ONE_SHA256)
        .expect("the trust file is written");

    assert!(path.exists(), "the trust record lives in the config dir");
}
