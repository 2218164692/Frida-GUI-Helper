//! Contract tests for the CodeShare commands.

use serde_json::json;

use super::*;
use crate::commands::test_support::{decode, field, run, wire_keys, Harness};
use crate::error::ErrorCode;

/// The base URL the production client is pinned to.
const BASE: &str = crate::core::codeshare::DEFAULT_BASE_URL;

/// One browse page, shaped the way the origin serves it.
const BROWSE_PAGE: &str = r#"<!doctype html><html><body>
    <article>
      <h2><a href="/@alice/demo-hook/">Demo Hook</a></h2>
      <h3>12 | 3K</h3>
      <p>First fixture</p>
    </article>
    <nav><a href="?page=2">2</a></nav>
    </body></html>"#;

/// The source a project fetch returns, and the payload that carries it.
const SOURCE: &str = "Java.perform(function () { console.log('demo'); });";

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

#[test]
fn codeshare_search_returns_the_parsed_page_in_camel_case() {
    let harness = Harness::new();
    harness
        .share
        .serve(format!("{BASE}/search/?query=demo"), BROWSE_PAGE);

    let result = run(codeshare_search(
        harness.state(),
        decode(json!({"query": "demo", "page": 1})),
    ))
    .expect("the page is served");
    let encoded = serde_json::to_value(&result).expect("the result serialises");

    assert_eq!(
        wire_keys(&encoded),
        [
            "cachedAt",
            "items",
            "page",
            "query",
            "source",
            "totalPages",
            "warning"
        ]
    );
    assert_eq!(field(&encoded, "query"), &json!("demo"));
    assert_eq!(field(&encoded, "source"), &json!("online"));

    let item = &field(&encoded, "items")[0];
    assert_eq!(
        wire_keys(item),
        [
            "description",
            "likes",
            "name",
            "owner",
            "reference",
            "slug",
            "url",
            "views"
        ]
    );
    assert_eq!(field(item, "reference"), &json!("alice/demo-hook"));
}

#[test]
fn codeshare_project_returns_the_source_its_fingerprint_and_its_trust_state() {
    let harness = Harness::new();
    harness.share.serve(
        format!("{BASE}/api/project/alice/demo/"),
        project_json(SOURCE),
    );

    let project = run(codeshare_project(
        harness.state(),
        decode(json!({"reference": "alice/demo"})),
    ))
    .expect("the project is served");
    let encoded = serde_json::to_value(&project).expect("the project serialises");

    assert_eq!(
        wire_keys(&encoded),
        [
            "cachedAt",
            "description",
            "fingerprint",
            "fridaVersion",
            "id",
            "likes",
            "name",
            "origin",
            "owner",
            "reference",
            "slug",
            "source",
            "trustState",
            "url",
            "warning"
        ],
        "the mirror in frontend/src/ipc/types.ts declares exactly these"
    );
    assert_eq!(project.reference, "alice/demo");
    assert_eq!(project.source, SOURCE);
    assert_eq!(
        project.fingerprint.len(),
        64,
        "the fingerprint is a SHA-256"
    );
    assert_eq!(field(&encoded, "trustState"), &json!("new"));
    assert_eq!(field(&encoded, "origin"), &json!("online"));
    assert_eq!(
        field(&encoded, "fridaVersion"),
        &json!("17.2.0"),
        "the author's declared version is reported as-is"
    );
}

#[test]
fn an_out_of_range_page_or_query_is_refused_before_the_network() {
    let harness = Harness::new();

    let error = run(codeshare_search(
        harness.state(),
        decode(json!({"query": "demo", "page": 0})),
    ))
    .expect_err("page zero does not exist");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);

    let error = run(codeshare_search(
        harness.state(),
        decode(json!({"query": "q".repeat(121), "page": 1})),
    ))
    .expect_err("the query is too long");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);

    assert!(harness.share.calls().is_empty());
}

#[test]
fn an_unreachable_origin_is_a_classified_failure() {
    let harness = Harness::new();

    let error = run(codeshare_search(
        harness.state(),
        decode(json!({"query": "demo", "page": 1})),
    ))
    .expect_err("nothing serves this page");

    assert_eq!(error.code, ErrorCode::CodeshareUnreachable);
}

#[test]
fn a_malformed_project_reference_is_refused_at_the_boundary() {
    let harness = Harness::new();

    let error = run(codeshare_project(
        harness.state(),
        decode(json!({"reference": "not-a-reference"})),
    ))
    .expect_err("a reference is author/project");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);

    let error = run(codeshare_project(
        harness.state(),
        decode(json!({"reference": "  "})),
    ))
    .expect_err("a blank reference names nothing");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);

    assert!(harness.share.calls().is_empty());
}

#[test]
fn codeshare_trust_records_a_reviewed_fingerprint_and_refuses_a_bad_one() {
    let harness = Harness::new();
    let fingerprint = "a".repeat(64);

    let state = codeshare_trust(
        harness.state(),
        decode(json!({"reference": "@alice/demo/", "fingerprint": fingerprint})),
    )
    .expect("a reviewed source is trusted");
    assert_eq!(state, crate::core::storage::TrustState::Trusted);

    assert_eq!(
        harness.state().storage.trust().get("alice/demo"),
        Some(fingerprint)
    );

    let error = codeshare_trust(
        harness.state(),
        decode(json!({"reference": "alice/demo", "fingerprint": "short"})),
    )
    .expect_err("a fingerprint is a SHA-256 digest");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);
}
