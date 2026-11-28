//! A tolerant reader for the CodeShare browse/search page.
//!
//! CodeShare is server-rendered HTML with one `<article>` per project. Parsing it
//! does not justify an HTML5 tree builder and a CSS selector engine — together
//! several megabytes of dependency for four element names — so this module
//! scans the markup directly:
//!
//! - tags are found by a small tokenizer that honours quoted attribute values,
//!   comments, doctype declarations, and self-closing tags;
//! - `<article>`, `<h2>`, `<a>`, `<h3>`, and `<p>` are located by name, with
//!   nesting counted so a stray unclosed tag cannot swallow the list;
//! - `<script>` and `<style>` bodies are dropped before scanning, because their
//!   text contains `<` sequences that are not tags.
//!
//! Everything the page says that this module does not understand is ignored, and
//! a page whose structure changed yields [`HtmlError`] instead of an empty list,
//! so the caller can fall back to its cache and say why.

use super::ProjectSummary;

/// One parsed browse page.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct BrowsePage {
    /// Projects in page order.
    pub items: Vec<ProjectSummary>,
    /// Highest page number the pagination links mention; at least one.
    pub total_pages: u32,
}

/// Why a page could not be turned into a project list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HtmlError {
    /// No `<article>` at all: the page is not a browse page.
    NoProjectList,
    /// Articles exist, but none carries a project link.
    UnrecognisedLinks,
}

impl HtmlError {
    /// The user-facing explanation for this failure.
    pub(super) fn message(self) -> &'static str {
        match self {
            Self::NoProjectList => {
                "the page did not contain a project list; the CodeShare layout may have changed"
            }
            Self::UnrecognisedLinks => {
                "the page contained project cards but no project link; the CodeShare layout may \
                 have changed"
            }
        }
    }
}

/// Parses one browse/search page.
pub(super) fn parse(document: &str, base_url: &str) -> Result<BrowsePage, HtmlError> {
    let document = strip_raw_text(document);

    let mut items = Vec::new();
    let mut saw_article = false;
    let mut cursor = 0;

    while let Some(article) = find_element(&document, "article", cursor) {
        saw_article = true;
        cursor = article.end;
        if let Some(summary) = summary_from_article(&article, base_url) {
            items.push(summary);
        }
    }

    let text = text_of(&document).to_lowercase();
    if items.is_empty() {
        if text.contains("no results found") {
            return Ok(BrowsePage {
                items,
                total_pages: 1,
            });
        }
        return Err(if saw_article {
            HtmlError::UnrecognisedLinks
        } else {
            HtmlError::NoProjectList
        });
    }

    Ok(BrowsePage {
        items,
        total_pages: total_pages(&document),
    })
}

/// One located element: its attributes, its inner markup, and where it ends.
struct Element<'a> {
    attributes: Vec<(String, String)>,
    inner: &'a str,
    /// Byte index just past the closing tag.
    end: usize,
}

impl Element<'_> {
    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// One tag the tokenizer recognised.
struct Tag {
    name: String,
    attributes: Vec<(String, String)>,
    closing: bool,
    self_closing: bool,
    /// Byte index of the opening `<`.
    start: usize,
    /// Byte index just past the closing `>`.
    end: usize,
}

fn summary_from_article(article: &Element<'_>, base_url: &str) -> Option<ProjectSummary> {
    let heading = find_element(article.inner, "h2", 0)?;
    let link = find_element(heading.inner, "a", 0)?;
    let href = link.attribute("href")?;
    let (reference, owner, slug) = project_reference(&decode_entities(href))?;

    let stats = find_element(article.inner, "h3", 0)
        .map(|element| text_of(element.inner))
        .unwrap_or_default();
    let (likes, views) = parse_stats(&stats);

    let description = find_element(article.inner, "p", 0)
        .map(|element| text_of(element.inner))
        .unwrap_or_default();

    Some(ProjectSummary {
        reference: reference.clone(),
        name: text_of(heading.inner),
        description,
        owner,
        slug,
        likes,
        views,
        url: format!("{base_url}/@{reference}/"),
    })
}

/// The highest page number any pagination link mentions.
fn total_pages(document: &str) -> u32 {
    let mut total = 1;
    let mut cursor = 0;

    while let Some(tag) = next_tag(document, cursor) {
        cursor = tag.end;
        if tag.closing || tag.name != "a" {
            continue;
        }
        let Some(href) = tag
            .attributes
            .iter()
            .find(|(key, _)| key == "href")
            .map(|(_, value)| value.as_str())
        else {
            continue;
        };
        if let Some(page) = page_from_query(&decode_entities(href)) {
            total = total.max(page);
        }
    }

    total
}

/// Reads the `page` parameter out of a pagination link.
fn page_from_query(href: &str) -> Option<u32> {
    let query = href.split_once('?')?.1;
    let query = query.split('#').next().unwrap_or(query);

    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        if key != "page" {
            return None;
        }
        value.parse::<u32>().ok().filter(|page| *page > 0)
    })
}

/// Splits `owner/slug` out of a project URL.
fn project_reference(href: &str) -> Option<(String, String, String)> {
    let path = match href.find("://") {
        Some(scheme) => {
            let rest = &href[scheme + 3..];
            rest.find('/').map_or("", |slash| &rest[slash..])
        }
        None => href,
    };
    let path = path.split(['?', '#']).next().unwrap_or(path);

    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    if segments.len() != 2 {
        return None;
    }

    let owner = segments[0].strip_prefix('@')?;
    let slug = segments[1];
    let reference = super::normalize_reference(&format!("{owner}/{slug}"))?;

    Some((reference, owner.to_owned(), slug.to_owned()))
}

/// Reads `12 | 3K` into likes and views.
fn parse_stats(value: &str) -> (u32, String) {
    let mut parts = value.split('|').map(str::trim);
    let likes = parts
        .next()
        .and_then(|part| part.parse::<u32>().ok())
        .unwrap_or(0);
    let views = parts.next().unwrap_or_default().to_owned();

    (likes, views)
}

/// Finds the first `<name>` element at or after `from`.
fn find_element<'a>(document: &'a str, name: &str, from: usize) -> Option<Element<'a>> {
    let mut cursor = from;

    while let Some(tag) = next_tag(document, cursor) {
        cursor = tag.end;
        if tag.closing || tag.self_closing || tag.name != name {
            continue;
        }

        let inner_start = tag.end;
        let (inner_end, end) =
            matching_close(document, inner_start, name).unwrap_or((document.len(), document.len()));

        return Some(Element {
            attributes: tag.attributes,
            inner: &document[inner_start..inner_end],
            end,
        });
    }

    None
}

/// Locates the closing tag that balances an already-opened element.
fn matching_close(document: &str, from: usize, name: &str) -> Option<(usize, usize)> {
    let mut depth = 1_u32;
    let mut cursor = from;

    while let Some(tag) = next_tag(document, cursor) {
        cursor = tag.end;
        if tag.self_closing || tag.name != name {
            continue;
        }
        if tag.closing {
            depth -= 1;
            if depth == 0 {
                return Some((tag.start, tag.end));
            }
        } else {
            depth += 1;
        }
    }

    None
}

/// The next tag at or after `from`, skipping comments and declarations.
fn next_tag(document: &str, from: usize) -> Option<Tag> {
    let bytes = document.as_bytes();
    let mut index = from;

    while index < bytes.len() {
        if bytes[index] != b'<' {
            index += 1;
            continue;
        }

        match bytes.get(index + 1).copied() {
            Some(b'!') => {
                index = skip_declaration(document, index).unwrap_or(bytes.len());
                continue;
            }
            Some(b'?') => {
                index = skip_to_gt(document, index).unwrap_or(bytes.len());
                continue;
            }
            _ => {}
        }

        let closing = bytes.get(index + 1) == Some(&b'/');
        let name_start = index + if closing { 2 } else { 1 };
        if !bytes.get(name_start).is_some_and(u8::is_ascii_alphabetic) {
            index += 1;
            continue;
        }

        let name_end = scan_name(bytes, name_start);
        let name = document[name_start..name_end].to_ascii_lowercase();
        let parsed = parse_attributes(document, name_end)?;

        return Some(Tag {
            name,
            attributes: parsed.items,
            closing,
            self_closing: parsed.self_closing,
            start: index,
            end: parsed.end,
        });
    }

    None
}

fn scan_name(bytes: &[u8], from: usize) -> usize {
    let mut end = from;
    while bytes
        .get(end)
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b':' | b'_'))
    {
        end += 1;
    }
    end
}

/// One tag's attribute list plus where the tag ends.
struct ParsedAttributes {
    items: Vec<(String, String)>,
    /// Byte index just past the closing `>`.
    end: usize,
    self_closing: bool,
}

/// Reads attributes up to the closing `>`.
fn parse_attributes(document: &str, from: usize) -> Option<ParsedAttributes> {
    let bytes = document.as_bytes();
    let mut attributes = Vec::new();
    let mut index = from;

    loop {
        while bytes.get(index).is_some_and(u8::is_ascii_whitespace) {
            index += 1;
        }

        match bytes.get(index) {
            None => {
                return Some(ParsedAttributes {
                    items: attributes,
                    end: bytes.len(),
                    self_closing: false,
                })
            }
            Some(b'>') => {
                return Some(ParsedAttributes {
                    items: attributes,
                    end: index + 1,
                    self_closing: false,
                })
            }
            Some(b'/') => {
                if bytes.get(index + 1) == Some(&b'>') {
                    return Some(ParsedAttributes {
                        items: attributes,
                        end: index + 2,
                        self_closing: true,
                    });
                }
                index += 1;
            }
            Some(_) => {
                let (name, next) = read_attribute(document, index)?;
                attributes.push(name);
                index = next;
            }
        }
    }
}

/// Reads one `key`, `key=value`, `key="value"`, or `key='value'`.
fn read_attribute(document: &str, from: usize) -> Option<((String, String), usize)> {
    let bytes = document.as_bytes();
    let mut index = from;

    while bytes
        .get(index)
        .is_some_and(|byte| !byte.is_ascii_whitespace() && !matches!(byte, b'=' | b'>' | b'/'))
    {
        index += 1;
    }
    if index == from {
        // A stray character the tokenizer does not model; skip it.
        return Some(((String::new(), String::new()), from + 1));
    }

    let name = document[from..index].to_ascii_lowercase();
    while bytes.get(index).is_some_and(u8::is_ascii_whitespace) {
        index += 1;
    }
    if bytes.get(index) != Some(&b'=') {
        return Some(((name, String::new()), index));
    }

    index += 1;
    while bytes.get(index).is_some_and(u8::is_ascii_whitespace) {
        index += 1;
    }

    let value = match bytes.get(index) {
        Some(quote @ (b'"' | b'\'')) => {
            let quote = *quote;
            index += 1;
            let start = index;
            while bytes.get(index).is_some_and(|byte| *byte != quote) {
                index += 1;
            }
            let value = document[start..index].to_owned();
            if bytes.get(index).is_some() {
                index += 1;
            }
            value
        }
        Some(_) => {
            let start = index;
            while bytes
                .get(index)
                .is_some_and(|byte| !byte.is_ascii_whitespace() && *byte != b'>')
            {
                index += 1;
            }
            document[start..index].to_owned()
        }
        None => String::new(),
    };

    Some(((name, value), index))
}

fn skip_declaration(document: &str, from: usize) -> Option<usize> {
    let rest = document.get(from..)?;
    if rest.starts_with("<!--") {
        return rest.find("-->").map(|end| from + end + 3);
    }
    skip_to_gt(document, from)
}

fn skip_to_gt(document: &str, from: usize) -> Option<usize> {
    document.get(from..)?.find('>').map(|end| from + end + 1)
}

/// Drops `<script>` and `<style>` bodies, which contain markup-like text.
fn strip_raw_text(document: &str) -> String {
    let mut output = String::with_capacity(document.len());
    let mut cursor = 0;
    let mut copied = 0;

    while let Some(tag) = next_tag(document, cursor) {
        cursor = tag.end;
        if tag.closing || !matches!(tag.name.as_str(), "script" | "style") {
            continue;
        }

        let Some((_, body_end)) = matching_close(document, tag.end, &tag.name) else {
            break;
        };
        output.push_str(&document[copied..tag.start]);
        copied = body_end;
        cursor = body_end;
    }

    output.push_str(&document[copied..]);
    output
}

/// The visible text of a markup fragment, whitespace-collapsed.
fn text_of(fragment: &str) -> String {
    let mut text = String::with_capacity(fragment.len());
    let mut cursor = 0;
    let mut copied = 0;

    while let Some(tag) = next_tag(fragment, cursor) {
        text.push_str(&fragment[copied..tag.start]);
        cursor = tag.end;
        copied = tag.end;
    }
    text.push_str(&fragment[copied..]);

    decode_entities(&text)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Decodes the entities a project name or description may contain.
fn decode_entities(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;

    while let Some(index) = rest.find('&') {
        output.push_str(&rest[..index]);
        let tail = &rest[index..];
        let (decoded, consumed) = decode_entity(tail);
        output.push_str(&decoded);
        rest = &tail[consumed..];
    }
    output.push_str(rest);

    output
}

fn decode_entity(tail: &str) -> (String, usize) {
    for (entity, value) in [
        ("&amp;", "&"),
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&quot;", "\""),
        ("&apos;", "'"),
        ("&#39;", "'"),
        ("&nbsp;", " "),
    ] {
        if tail.starts_with(entity) {
            return (value.to_owned(), entity.len());
        }
    }

    if let Some(rest) = tail.strip_prefix("&#") {
        if let Some(end) = rest.find(';') {
            let digits = &rest[..end];
            let code = if let Some(hex) = digits
                .strip_prefix('x')
                .or_else(|| digits.strip_prefix('X'))
            {
                u32::from_str_radix(hex, 16).ok()
            } else {
                digits.parse::<u32>().ok()
            };
            if let Some(character) = code.and_then(char::from_u32) {
                return (character.to_string(), 2 + end + 1);
            }
        }
    }

    ("&".to_owned(), 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_URL: &str = "https://codeshare.test";

    #[test]
    fn a_browse_page_yields_reference_name_stats_and_pagination() {
        let page = parse(
            r#"<!doctype html><html><head><title>browse</title></head><body>
            <article>
              <h2><a href="https://codeshare.frida.re/@alice/demo-hook/">Demo Hook &amp; friends</a></h2>
              <h3>12 | 3K</h3>
              <h4>Uploaded by: <a href="/@alice/">@alice</a></h4>
              <p>Demo  description</p>
            </article>
            <a href="?page=7">7</a>
            </body></html>"#,
            BASE_URL,
        )
        .expect("the fixture parses");

        assert_eq!(page.items.len(), 1);
        let item = &page.items[0];
        assert_eq!(item.reference, "alice/demo-hook");
        assert_eq!(item.owner, "alice");
        assert_eq!(item.slug, "demo-hook");
        assert_eq!(item.name, "Demo Hook & friends");
        assert_eq!(item.description, "Demo description");
        assert_eq!(item.likes, 12);
        assert_eq!(item.views, "3K");
        assert_eq!(item.url, "https://codeshare.test/@alice/demo-hook/");
        assert_eq!(page.total_pages, 7);
    }

    #[test]
    fn no_results_is_an_empty_page_not_a_failure() {
        let page = parse(
            r#"<html><body><article><h2>No results found for "missing"</h2>
            <p>Try a different search term.</p></article></body></html>"#,
            BASE_URL,
        )
        .expect("an empty result is not an error");

        assert!(page.items.is_empty());
        assert_eq!(page.total_pages, 1);
    }

    #[test]
    fn no_results_without_an_article_is_also_an_empty_page() {
        let page = parse(
            "<html><body><p>No results found.</p></body></html>",
            BASE_URL,
        )
        .expect("an empty result is not an error");

        assert!(page.items.is_empty());
    }

    #[test]
    fn an_unrecognised_page_is_an_error_rather_than_an_empty_list() {
        assert_eq!(
            parse("<html><body><h1>maintenance</h1></body></html>", BASE_URL),
            Err(HtmlError::NoProjectList)
        );
        assert_eq!(
            parse(
                r#"<html><body><article><h2><a href="/about/">About</a></h2></article></body></html>"#,
                BASE_URL
            ),
            Err(HtmlError::UnrecognisedLinks)
        );
    }

    #[test]
    fn a_relative_link_resolves_against_the_configured_origin() {
        let page = parse(
            r#"<article><h2><a href="/@bob/ssl-pinning/">SSL Pinning</a></h2></article>"#,
            "https://mirror.test",
        )
        .expect("parses");

        assert_eq!(page.items[0].reference, "bob/ssl-pinning");
        assert_eq!(page.items[0].url, "https://mirror.test/@bob/ssl-pinning/");
    }

    #[test]
    fn several_articles_keep_their_order_and_share_one_pagination() {
        let page = parse(
            r#"<article><h2><a href="/@a/one/">One</a></h2></article>
               <article><h2><a href="/@b/two/">Two</a></h2></article>
               <nav><a href="?query=x&amp;page=2">2</a><a href="?query=x&amp;page=9">9</a></nav>"#,
            BASE_URL,
        )
        .expect("parses");

        let references: Vec<&str> = page
            .items
            .iter()
            .map(|item| item.reference.as_str())
            .collect();
        assert_eq!(references, ["a/one", "b/two"]);
        assert_eq!(page.total_pages, 9);
    }

    #[test]
    fn script_bodies_do_not_confuse_the_tokenizer() {
        let page = parse(
            r#"<html><head><script>if (a < b) { document.write("<article>"); }</script></head>
               <body><article><h2><a href="/@a/one/">One</a></h2></article></body></html>"#,
            BASE_URL,
        )
        .expect("parses");

        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].name, "One");
    }

    #[test]
    fn an_attribute_value_may_contain_a_greater_than_sign() {
        let tag = next_tag(r#"<a title="a > b" href="/@a/b/">x</a>"#, 0).expect("a tag");
        assert_eq!(tag.attributes[1], ("href".to_owned(), "/@a/b/".to_owned()));
    }

    #[test]
    fn entities_are_decoded() {
        assert_eq!(
            decode_entities("a &amp; b &#65; &#x42; &unknown;"),
            "a & b A B &unknown;"
        );
    }

    #[test]
    fn pagination_ignores_a_zero_or_missing_page() {
        assert_eq!(page_from_query("?page=0"), None);
        assert_eq!(page_from_query("?query=x"), None);
        assert_eq!(page_from_query("?query=x&page=3#top"), Some(3));
    }
}
