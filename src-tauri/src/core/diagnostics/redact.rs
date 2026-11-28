//! Redaction: the one place a host path, a device serial, or a credential stops
//! being text (docs/ARCHITECTURE.md §4.7).
//!
//! Every string that crosses the IPC boundary or leaves in a diagnostic bundle
//! passes through [`redact`] first. Two layers do the work:
//!
//! - **Known values.** The active serial, the resolved tool paths, and the
//!   per-user directories are replaced literally, in both their backslash and
//!   forward-slash spellings, longest first so a full path wins over its root.
//! - **Patterns.** A home directory or a credential is scrubbed even when the
//!   caller never registered it: `C:\Users\<name>`, `/Users/<name>`,
//!   `/home/<name>`, a temp directory, `Bearer <token>`, and `token=…`.
//!
//! The count is returned with the text, because "the bundle says three
//! redactions" is a claim a diagnostics reader can check.

/// Replacement for a device serial.
pub const DEVICE_SERIAL_LABEL: &str = "<DEVICE_SERIAL>";
/// Replacement for a temp directory prefix.
pub const TEMP_LABEL: &str = "<TEMP>";
/// Replacement for a local path that is not a temp directory or a home.
pub const LOCAL_PATH_LABEL: &str = "<LOCAL_PATH>";
/// Replacement for the user segment of a home directory.
pub const USER_LABEL: &str = "<USER>";
/// Replacement for a bearer token or an assigned credential.
pub const TOKEN_LABEL: &str = "<TOKEN>";

/// The Windows home spelling every redacted home collapses to.
const WINDOWS_USER_LABEL: &str = "C:\\Users\\<USER>";
/// The macOS home spelling every redacted home collapses to.
const UNIX_USERS_LABEL: &str = "/Users/<USER>";
/// The Linux home spelling every redacted home collapses to.
const UNIX_HOME_LABEL: &str = "/home/<USER>";

/// Shortest secret worth replacing: a two-character value would corrupt text.
const MIN_SECRET_CHARS: usize = 3;

/// Shortest assigned value worth replacing, so `token=1` is not rewritten.
const MIN_TOKEN_CHARS: usize = 3;

/// Shortest bearer credential worth replacing.
const MIN_BEARER_CHARS: usize = 8;

/// Keys whose assigned value is a credential.
///
/// Longest first, so `access_token` wins over `token` and the scanner never has
/// to backtrack.
const SECRET_KEYS: [&str; 7] = [
    "access_token",
    "authorization",
    "api_key",
    "apikey",
    "password",
    "secret",
    "token",
];

/// Redacted text plus how many replacements produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redaction {
    /// The scrubbed text.
    pub text: String,
    /// How many separate replacements were made.
    pub redactions: usize,
}

impl Redaction {
    /// An empty redaction, used as the identity of one layer.
    fn none() -> Self {
        Self {
            text: String::new(),
            redactions: 0,
        }
    }

    /// Adopts one layer's text and adds its count: keyword arguments would hide
    /// that every layer replaces the text the previous one produced.
    fn absorb(&mut self, step: Self) {
        self.text = step.text;
        self.redactions += step.redactions;
    }
}

/// Replaces every secret, home, temp path, and credential in `text`.
///
/// `secrets` are values known in advance — the device serial, tool paths, the
/// user's home/config/temp directories. A value shorter than three characters
/// is ignored: replacing it would mangle unrelated text without hiding anything.
#[must_use]
pub fn redact<S: AsRef<str>>(text: &str, secrets: &[S]) -> Redaction {
    let mut result = Redaction {
        text: text.to_owned(),
        redactions: 0,
    };
    result.absorb(scrub_secrets(&result.text, secrets));
    result.absorb(scrub_windows_paths(&result.text));
    result.absorb(scrub_unix_paths(&result.text));
    result.absorb(scrub_key_values(&result.text));
    result.absorb(scrub_bearer_tokens(&result.text));
    result
}

/// Which label a known secret collapses to.
fn label_for(value: &str) -> &'static str {
    let lowered = value.to_ascii_lowercase();
    if lowered.contains("temp") || lowered.contains("tmp") {
        return TEMP_LABEL;
    }
    if value.contains(['\\', '/', ':']) {
        return LOCAL_PATH_LABEL;
    }
    DEVICE_SERIAL_LABEL
}

/// Layer one: the literal secrets the caller registered.
fn scrub_secrets<S: AsRef<str>>(text: &str, secrets: &[S]) -> Redaction {
    let mut needles: Vec<(String, &'static str)> = Vec::new();
    for secret in secrets {
        let secret = secret.as_ref().trim();
        if secret.chars().count() < MIN_SECRET_CHARS {
            continue;
        }

        let label = label_for(secret);
        needles.push((secret.to_owned(), label));

        // A Windows path appears both ways in real output: in a command line
        // with backslashes and in a URI or a POSIX-style trace with slashes.
        let forward = secret.replace('\\', "/");
        if forward != secret {
            needles.push((forward, label));
        }
    }

    needles.sort_by_key(|needle| std::cmp::Reverse(needle.0.len()));
    needles.dedup_by(|left, right| left.0 == right.0);

    let mut result = Redaction {
        text: text.to_owned(),
        redactions: 0,
    };
    for (needle, label) in needles {
        let hits = result.text.matches(needle.as_str()).count();
        if hits == 0 {
            continue;
        }
        result.text = result.text.replace(needle.as_str(), label);
        result.redactions += hits;
    }
    result
}

/// Layer two: Windows paths that identify the host or the user.
///
/// A temp prefix is checked before a home prefix, so `…\AppData\Local\Temp`
/// becomes `<TEMP>` rather than `C:\Users\<USER>\AppData\Local\Temp`.
fn scrub_windows_paths(text: &str) -> Redaction {
    let bytes = text.as_bytes();
    let mut result = Redaction::none();
    let mut copied = 0;
    let mut index = 0;

    while index + 2 < bytes.len() {
        let is_drive = bytes[index].is_ascii_alphabetic()
            && bytes[index + 1] == b':'
            && is_separator(bytes[index + 2]);
        if !is_drive {
            index += 1;
            continue;
        }

        let Some((end, label)) = match_windows_path(bytes, index + 3) else {
            index += 1;
            continue;
        };

        result.text.push_str(&text[copied..index]);
        result.text.push_str(label);
        result.redactions += 1;
        copied = end;
        index = end;
    }

    result.text.push_str(&text[copied..]);
    result
}

/// Matches a temp prefix or a home prefix directly after `X:\`.
fn match_windows_path(bytes: &[u8], at: usize) -> Option<(usize, &'static str)> {
    let temp = match_users_then(bytes, at, &["appdata", "local", "temp"])
        .or_else(|| match_chain(bytes, at, &["temp"]))
        .or_else(|| match_chain(bytes, at, &["windows", "temp"]));
    if let Some(end) = temp {
        return Some((end, TEMP_LABEL));
    }

    match_users_then(bytes, at, &[]).map(|end| (end, WINDOWS_USER_LABEL))
}

/// Matches `users\<name>` followed by the optional `tail` chain.
fn match_users_then(bytes: &[u8], at: usize, tail: &[&str]) -> Option<usize> {
    let after_users = take_word_ci(bytes, at, "users")?;
    let after_separator = take_separator(bytes, after_users)?;
    let after_name = take_name(bytes, after_separator)?;
    if tail.is_empty() {
        return Some(after_name);
    }

    let after_name_separator = take_separator(bytes, after_name)?;
    match_chain(bytes, after_name_separator, tail)
}

/// Layer three: POSIX paths that identify the host or the user.
fn scrub_unix_paths(text: &str) -> Redaction {
    let bytes = text.as_bytes();
    let mut result = Redaction::none();
    let mut copied = 0;
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] != b'/' || !is_unix_path_start(bytes, index) {
            index += 1;
            continue;
        }

        let Some((end, label)) = match_unix_path(bytes, index + 1) else {
            index += 1;
            continue;
        };

        result.text.push_str(&text[copied..index]);
        result.text.push_str(label);
        result.redactions += 1;
        copied = end;
        index = end;
    }

    result.text.push_str(&text[copied..]);
    result
}

/// Matches a temp root or a home directory directly after a leading `/`.
fn match_unix_path(bytes: &[u8], at: usize) -> Option<(usize, &'static str)> {
    if let Some(end) = match_chain(bytes, at, &["tmp"])
        .or_else(|| match_chain(bytes, at, &["var", "tmp"]))
        .or_else(|| match_chain(bytes, at, &["private", "tmp"]))
        .or_else(|| match_chain(bytes, at, &["private", "var", "folders"]))
        .or_else(|| match_chain(bytes, at, &["var", "folders"]))
    {
        return Some((end, TEMP_LABEL));
    }
    if let Some(end) = match_chain(bytes, at, &["users"]) {
        let after_separator = take_separator(bytes, end)?;
        return take_name(bytes, after_separator).map(|end| (end, UNIX_USERS_LABEL));
    }
    if let Some(end) = match_chain(bytes, at, &["home"]) {
        let after_separator = take_separator(bytes, end)?;
        return take_name(bytes, after_separator).map(|end| (end, UNIX_HOME_LABEL));
    }
    None
}

/// Layer four: `token=…`, `api_key: …`, `password="…"`.
fn scrub_key_values(text: &str) -> Redaction {
    let bytes = text.as_bytes();
    let mut result = Redaction::none();
    let mut copied = 0;
    let mut index = 0;

    while index < bytes.len() {
        let assignment = SECRET_KEYS.iter().find_map(|key| {
            let end = take_word_ci(bytes, index, key)?;
            if index > 0 && is_name_byte(bytes[index - 1]) {
                return None;
            }
            let (start, end) = match_assignment(bytes, end)?;
            // A bare `Bearer` value belongs to the bearer rule, which also
            // covers the credential that follows it.
            if bytes[start..end].eq_ignore_ascii_case(b"bearer") {
                return None;
            }
            Some((start, end))
        });

        let Some((start, end)) = assignment else {
            index += 1;
            continue;
        };

        result.text.push_str(&text[copied..start]);
        result.text.push_str(TOKEN_LABEL);
        result.redactions += 1;
        copied = end;
        index = end;
    }

    result.text.push_str(&text[copied..]);
    result
}

/// Layer five: `Bearer <credential>`.
fn scrub_bearer_tokens(text: &str) -> Redaction {
    let bytes = text.as_bytes();
    let mut result = Redaction::none();
    let mut copied = 0;
    let mut index = 0;

    while index < bytes.len() {
        let Some(after_scheme) = take_word_ci(bytes, index, "bearer") else {
            index += 1;
            continue;
        };
        if index > 0 && is_name_byte(bytes[index - 1]) {
            index += 1;
            continue;
        }

        let start = skip_spaces(bytes, after_scheme);
        let end = take_credential(bytes, start);

        // A label this module already produced is final: rewriting it would
        // overwrite its meaning and count a redaction that did not happen.
        if is_redaction_label(&bytes[start..end]) {
            index = end;
            continue;
        }
        if end - start < MIN_BEARER_CHARS {
            index += 1;
            continue;
        }

        result.text.push_str(&text[copied..start]);
        result.text.push_str(TOKEN_LABEL);
        result.redactions += 1;
        copied = end;
        index = end;
    }

    result.text.push_str(&text[copied..]);
    result
}

/// Consumes `[ =: ]` then the assigned value, returning the byte range that must
/// be replaced.
///
/// A quoted value's range excludes both quotes, so `api_key: "secret"` becomes
/// `api_key: "<TOKEN>"`: replacing the opening quote instead would leave a
/// dangling one, measure the length floor against the quote, and miss that the
/// value is already a label.
fn match_assignment(bytes: &[u8], at: usize) -> Option<(usize, usize)> {
    let cursor = skip_spaces(bytes, at);
    if !matches!(bytes.get(cursor), Some(b'=') | Some(b':')) {
        return None;
    }
    let cursor = skip_spaces(bytes, cursor + 1);

    let (start, end) = match bytes.get(cursor) {
        Some(quote @ (b'"' | b'\'')) => {
            let mut end = cursor + 1;
            while bytes.get(end).is_some_and(|byte| byte != quote) {
                end += 1;
            }
            if end >= bytes.len() {
                // An unterminated quote is not an assignment we can honour.
                return None;
            }
            (cursor + 1, end)
        }
        Some(_) => (cursor, take_credential(bytes, cursor)),
        None => return None,
    };

    let value = bytes.get(start..end)?;
    if value.len() < MIN_TOKEN_CHARS || is_redaction_label(value) {
        return None;
    }
    Some((start, end))
}

/// Consumes the bytes of an unquoted credential.
fn take_credential(bytes: &[u8], at: usize) -> usize {
    let mut end = at;
    while let Some(byte) = bytes.get(end) {
        if byte.is_ascii_whitespace()
            || matches!(byte, b',' | b';' | b')' | b']' | b'}' | b'"' | b'\'')
        {
            break;
        }
        end += 1;
    }
    end
}

/// Whether a matched value is already a label this module produced.
///
/// Checking the value itself, not the surrounding text, is what makes redaction
/// idempotent: `<DEVICE_SERIAL>` after `Bearer` stays a serial, and
/// `"<TOKEN>"` inside an assignment stays a token.
fn is_redaction_label(value: &[u8]) -> bool {
    value.len() >= 2 && value[0] == b'<' && value[value.len() - 1] == b'>'
}

/// Matches `words` joined by single separators, case-insensitively.
fn match_chain(bytes: &[u8], at: usize, words: &[&str]) -> Option<usize> {
    let mut cursor = at;
    for (position, word) in words.iter().enumerate() {
        if position > 0 {
            cursor = take_separator(bytes, cursor)?;
        }
        cursor = take_word_ci(bytes, cursor, word)?;
    }
    is_segment_boundary(bytes, cursor).then_some(cursor)
}

fn take_word_ci(bytes: &[u8], at: usize, word: &str) -> Option<usize> {
    let end = at.checked_add(word.len())?;
    let candidate = bytes.get(at..end)?;
    candidate
        .eq_ignore_ascii_case(word.as_bytes())
        .then_some(end)
}

fn take_separator(bytes: &[u8], at: usize) -> Option<usize> {
    bytes.get(at).filter(|byte| is_separator(**byte))?;
    Some(at + 1)
}

fn take_name(bytes: &[u8], at: usize) -> Option<usize> {
    let mut end = at;
    while bytes.get(end).is_some_and(|byte| is_name_byte(*byte)) {
        end += 1;
    }
    (end > at).then_some(end)
}

fn skip_spaces(bytes: &[u8], at: usize) -> usize {
    let mut cursor = at;
    while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
        cursor += 1;
    }
    cursor
}

fn is_separator(byte: u8) -> bool {
    byte == b'\\' || byte == b'/'
}

/// Whether `byte` may appear inside one path segment.
///
/// Bytes of a multi-byte UTF-8 character count as name bytes, so a non-ASCII
/// user name is consumed whole instead of being left behind.
fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || byte >= 0x80
        || matches!(
            byte,
            b'_' | b'.' | b'-' | b'~' | b'@' | b'+' | b'$' | b'%' | b'!' | b'#'
        )
}

/// Whether a matched word ends here rather than continuing into a longer name.
fn is_segment_boundary(bytes: &[u8], at: usize) -> bool {
    match bytes.get(at) {
        None => true,
        Some(byte) => !is_name_byte(*byte),
    }
}

/// Whether the slash at `index` starts a POSIX path rather than continuing one.
fn is_unix_path_start(bytes: &[u8], index: usize) -> bool {
    match index
        .checked_sub(1)
        .and_then(|previous| bytes.get(previous))
    {
        None => true,
        Some(previous) => {
            !is_name_byte(*previous) && !matches!(previous, b':' | b'\\' | b'/' | b'.')
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scrub(text: &str, secrets: &[&str]) -> Redaction {
        let owned: Vec<String> = secrets.iter().map(|secret| (*secret).to_owned()).collect();
        redact(text, &owned)
    }

    #[test]
    fn a_registered_serial_becomes_the_serial_label_and_is_counted() {
        let result = scrub(
            "device FAKE-SERIAL-0001 attached; FAKE-SERIAL-0001 online",
            &["FAKE-SERIAL-0001"],
        );

        assert_eq!(result.text.matches(DEVICE_SERIAL_LABEL).count(), 2);
        assert!(!result.text.contains("FAKE-SERIAL-0001"));
        assert_eq!(result.redactions, 2);
    }

    #[test]
    fn registered_paths_collapse_to_local_path_in_both_spellings() {
        let result = scrub(
            "cwd E:\\work\\frida | cwd E:/work/frida | config /srv/config",
            &["E:\\work\\frida", "/srv/config"],
        );

        assert_eq!(
            result.text,
            "cwd <LOCAL_PATH> | cwd <LOCAL_PATH> | config <LOCAL_PATH>"
        );
        assert_eq!(result.redactions, 3);
    }

    #[test]
    fn a_registered_temp_directory_collapses_to_temp() {
        let result = scrub(
            "script C:\\Users\\example-user\\AppData\\Local\\Temp\\frida-x\\hook.js",
            &["C:\\Users\\example-user\\AppData\\Local\\Temp\\frida-x"],
        );

        assert_eq!(result.text, "script <TEMP>\\hook.js");
        assert_eq!(result.redactions, 1);
    }

    #[test]
    fn an_unregistered_windows_home_is_scrubbed_without_the_user_name() {
        let result = scrub(
            r"opening C:\Users\example-user\AppData\Roaming\hook.js and C:/Users/other-user/x.js",
            &[],
        );

        assert!(!result.text.contains("example-user"));
        assert!(!result.text.contains("other-user"));
        assert_eq!(result.text.matches(WINDOWS_USER_LABEL).count(), 2);
        assert_eq!(result.redactions, 2);
    }

    #[test]
    fn an_unregistered_windows_temp_directory_is_scrubbed_whole() {
        let result = scrub(
            r"cache C:\Users\example-user\AppData\Local\Temp\frida-gui-helper\a.tmp",
            &[],
        );

        assert_eq!(result.text, r"cache <TEMP>\frida-gui-helper\a.tmp");
        assert_eq!(result.redactions, 1);
    }

    #[test]
    fn unix_home_directories_keep_their_root_and_drop_the_user() {
        let result = scrub(
            "log /Users/example-user/Library/logs/a.txt and /home/other-user/.config/b.json",
            &[],
        );

        assert_eq!(
            result.text,
            "log /Users/<USER>/Library/logs/a.txt and /home/<USER>/.config/b.json"
        );
        assert_eq!(result.redactions, 2);
    }

    #[test]
    fn unix_temp_directories_are_scrubbed() {
        let result = scrub("leftover /tmp/frida-gui-helper/s-1.js and /var/tmp/x", &[]);

        assert_eq!(
            result.text,
            "leftover <TEMP>/frida-gui-helper/s-1.js and <TEMP>/x"
        );
        assert_eq!(result.redactions, 2);
    }

    #[test]
    fn bearer_tokens_and_assigned_credentials_are_scrubbed() {
        let result = scrub(
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9 and token=abc123 and api_key: \"s3cr3t-value\"",
            &[],
        );

        assert_eq!(
            result.text,
            "Authorization: Bearer <TOKEN> and token=<TOKEN> and api_key: \"<TOKEN>\""
        );
        assert_eq!(result.redactions, 3);
    }

    #[test]
    fn a_quoted_credential_keeps_its_quotes() {
        for (input, expected) in [
            (r#"api_key: "s3cr3t-value""#, r#"api_key: "<TOKEN>""#),
            (r#"password='hunter2-hunter2'"#, r#"password='<TOKEN>'"#),
            (r#"token = "  spaced-value  ""#, r#"token = "<TOKEN>""#),
        ] {
            let result = scrub(input, &[]);
            assert_eq!(result.text, expected, "input: {input}");
            assert_eq!(result.redactions, 1, "input: {input}");
        }
    }

    #[test]
    fn a_short_quoted_value_is_left_alone() {
        // Two characters: the same floor an unquoted value has, and it must be
        // measured on the value itself, not on the quotes around it.
        for input in [r#"api_key: "ab""#, r#"api_key: """#, r#"secret: 'x'"#] {
            let result = scrub(input, &[]);
            assert_eq!(result.text, input);
            assert_eq!(result.redactions, 0, "input: {input}");
        }
    }

    #[test]
    fn a_quoted_label_is_already_redacted() {
        let once = scrub(r#"api_key: "abcdefgh""#, &[]);
        assert_eq!(once.text, r#"api_key: "<TOKEN>""#);

        let twice = redact(&once.text, &[] as &[String]);
        assert_eq!(twice.text, once.text);
        assert_eq!(twice.redactions, 0);
    }

    #[test]
    fn a_bearer_label_is_never_overwritten() {
        for label in [
            TOKEN_LABEL,
            DEVICE_SERIAL_LABEL,
            LOCAL_PATH_LABEL,
            TEMP_LABEL,
        ] {
            let text = format!("Bearer {label} and bearer {label}");
            let result = redact(&text, &[] as &[String]);

            assert_eq!(result.text, text, "label: {label}");
            assert_eq!(result.redactions, 0, "label: {label}");
        }
    }

    #[test]
    fn text_without_a_secret_is_returned_unchanged_and_uncounted() {
        let text = "Connected to Android device; sessions: 2";
        let result = scrub(text, &["FAKE-SERIAL-0001", "E:\\work"]);

        assert_eq!(result.text, text);
        assert_eq!(result.redactions, 0);
    }

    #[test]
    fn short_secrets_are_ignored_so_text_is_not_mangled() {
        let result = scrub("C:\\x", &["C:", "x"]);

        assert_eq!(result.text, "C:\\x");
        assert_eq!(result.redactions, 0);
    }

    #[test]
    fn a_lookalike_segment_is_not_mistaken_for_a_path() {
        let result = scrub(
            "C:\\Temporary\\notes.txt and C:\\Users\\x\\AppData\\Local\\Temp\\a and /tmpfoo/bar",
            &[],
        );

        assert!(result.text.contains("C:\\Temporary\\notes.txt"));
        assert!(result.text.contains("/tmpfoo/bar"));
        assert_eq!(result.redactions, 1);
    }

    #[test]
    fn a_non_ascii_user_name_is_scrubbed_without_splitting_a_character() {
        let result = scrub(
            "home C:\\Users\\使用者\\Documents\\hook.js and /home/使用者/x",
            &[],
        );

        assert!(!result.text.contains("使用者"));
        assert_eq!(result.text.matches(USER_LABEL).count(), 2);
        assert_eq!(result.redactions, 2);
    }

    #[test]
    fn redaction_is_idempotent_for_its_own_labels() {
        let once = scrub("Bearer abcdefghij and token=abcdefghij", &[]);
        let twice = redact(&once.text, &[] as &[String]);

        assert_eq!(twice.text, once.text);
        assert_eq!(twice.redactions, 0);
    }

    #[test]
    fn redaction_is_idempotent_for_every_label_it_produces() {
        let text = "auth Bearer abcdefghij api_key: 'hunter2-hunter2' ".to_owned()
            + " device FAKE-SERIAL-0001 cwd E:\\work\\frida home C:\\Users\\example-user\\x";
        let secrets = ["FAKE-SERIAL-0001", "E:\\work\\frida"];

        let once = scrub(&text, &secrets);
        assert_eq!(once.redactions, 5, "{}", once.text);

        let twice = redact(&once.text, &[] as &[String]);
        assert_eq!(twice.text, once.text);
        assert_eq!(twice.redactions, 0, "{}", twice.text);
    }
}
