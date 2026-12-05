//! Pure parsers and formatters behind the `adb` interface.
//!
//! Every function here is a total function of its text input: no process, no
//! clock, no device. That is what makes the quirks of real hardware testable —
//! `ps` column order differs between Android versions and OEM builds, `pm list
//! packages -f` embeds `=` inside paths, `adb devices -l` gained a
//! `transport_id` field late — and each quirk is pinned by a case below.

use super::{AppEntry, Device, DevicePlatform, ProcessInfo, DEFAULT_SERVER_PATH};
use crate::error::{AppError, ErrorCode};

/// Serial prefix a transport-configuration failure line starts with.
const DEVICE_STATE_AUTHORIZED: &str = "device";

/// Splits `adb devices -l` into the attached transports, sorted by serial.
///
/// The state column is whatever the device reported: `device` is the only
/// authorized state, and everything else (`unauthorized`, `offline`,
/// `recovery`, `sideload`, `bootloader`) is surfaced verbatim so the workbench
/// can explain it instead of guessing.
pub(super) fn parse_devices(output: &str) -> Vec<Device> {
    let mut devices: Vec<Device> = Vec::new();

    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("List of devices") || starts_with_diagnostic(line) {
            continue;
        }

        let fields: Vec<&str> = line.split_whitespace().collect();
        let [serial, state, attributes @ ..] = fields.as_slice() else {
            continue;
        };

        let mut device = Device {
            serial: (*serial).to_owned(),
            state: (*state).to_owned(),
            model: None,
            product: None,
            transport_id: None,
            is_authorized: *state == DEVICE_STATE_AUTHORIZED,
            platform: DevicePlatform::Android,
            os_version: None,
        };

        for attribute in attributes {
            let Some((key, value)) = attribute.split_once(':') else {
                continue;
            };
            match key {
                "model" => device.model = Some(value.to_owned()),
                "product" => device.product = Some(value.to_owned()),
                "transport_id" => device.transport_id = Some(value.to_owned()),
                _ => {}
            }
        }

        devices.push(device);
    }

    devices.sort_by(|left, right| left.serial.cmp(&right.serial));
    devices
}

/// Whether a line is `adb` chatter rather than a device row.
fn starts_with_diagnostic(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    line.starts_with('*') || lower.starts_with("adb ") || lower.starts_with("adb:")
}

/// Splits `pm list packages -f [-3]` into applications, sorted by package.
///
/// A row is `package:<apk path>=<package>`. The path itself can contain `=`
/// (Android 11+ uses `~~<hash>==` directory names), so the split has to happen
/// at the *last* separator — the reason this parser exists at all.
pub(super) fn parse_packages(output: &str) -> Vec<AppEntry> {
    let mut apps: Vec<AppEntry> = Vec::new();

    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        let row = line.strip_prefix("package:").unwrap_or(line);
        let (path, package) = match row.rsplit_once('=') {
            Some((path, package)) if !package.trim().is_empty() => {
                (Some(path.trim().to_owned()), package.trim().to_owned())
            }
            _ => (None, row.trim().to_owned()),
        };

        if package.is_empty() {
            continue;
        }

        // Third-party applications live under `/data/app`. Anything else —
        // `/system`, `/product`, `/vendor`, an overlay — ships with the system.
        let system = match path.as_deref() {
            Some(path) => !path.starts_with("/data/app"),
            None => true,
        };

        apps.push(AppEntry {
            name: package.clone(),
            package,
            path,
            system,
        });
    }

    apps.sort_by(|left, right| left.package.cmp(&right.package));
    apps
}

/// Splits `frida-ls-devices` output into the USB devices Frida can reach.
///
/// The table is column aligned, and the only reliable description of its columns
/// is the dashed divider under the header:
///
/// ```text
/// Id         Type  Name    OS
/// ---------  ----  ------  ----------------
/// 3c2f9e8b   usb   iPhone  iPhone OS 16.5.1
/// ```
///
/// A name and an OS string both contain spaces (`iPhone 14 Pro Max`,
/// `iPhone OS 16.5.1`), so slicing on whitespace would shift every field after
/// the first one. Column offsets taken from the divider keep them apart.
///
/// `local`, `socket`, and `barebone` rows describe this host, not a device, and
/// are dropped: they are reachable without a cable and are not something the
/// workbench can inject into.
pub(super) fn parse_frida_ls_devices(output: &str) -> Vec<Device> {
    let mut devices: Vec<Device> = Vec::new();
    let mut columns: Option<Vec<usize>> = None;

    for line in output.lines() {
        if line.trim().is_empty() {
            continue;
        }

        if columns.is_none() {
            let starts = dash_run_starts(line);
            if starts.len() >= 3 {
                columns = Some(starts);
            }
            continue;
        }

        let Some(columns) = columns.as_deref() else {
            continue;
        };
        let fields = split_at_columns(line, columns);
        let [id, kind, name, os] = fields.as_slice() else {
            continue;
        };

        // `local` and `remote`-style rows are this host and the network, not a
        // cable-attached device, and Frida's own `usb` type is the only one the
        // workbench manages.
        if !kind.eq_ignore_ascii_case("usb") {
            continue;
        }

        let serial = id.trim();
        if serial.is_empty() {
            continue;
        }

        let os = os.trim();
        let model = name.trim();

        devices.push(Device {
            serial: serial.to_owned(),
            state: DEVICE_STATE_AUTHORIZED.to_owned(),
            model: (!model.is_empty()).then(|| model.to_owned()),
            product: None,
            transport_id: None,
            is_authorized: true,
            platform: platform_from_os(os),
            os_version: (!os.is_empty()).then(|| os.to_owned()),
        });
    }

    devices.sort_by(|left, right| left.serial.cmp(&right.serial));
    devices
}

/// The OS family an `frida-ls-devices` OS string names.
fn platform_from_os(os: &str) -> DevicePlatform {
    let lowered = os.to_ascii_lowercase();

    if lowered.contains("ios") || lowered.contains("iphone") || lowered.contains("ipad") {
        DevicePlatform::Ios
    } else {
        DevicePlatform::Android
    }
}

/// Character offsets where each dashed run of a divider line begins.
fn dash_run_starts(line: &str) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut previous_dash = false;

    for (index, character) in line.chars().enumerate() {
        if character == '-' {
            if !previous_dash {
                starts.push(index);
            }
            previous_dash = true;
        } else if !character.is_whitespace() {
            // Not a divider after all: a header or a data row.
            return Vec::new();
        } else {
            previous_dash = false;
        }
    }

    starts
}

/// Slices `line` at the character offsets `columns`, trimming each field.
///
/// The last column runs to the end of the line, so an OS string with spaces is
/// kept whole. Offsets are character indices, not bytes: the table is aligned by
/// display column, and a byte index would split a multi-byte character.
fn split_at_columns(line: &str, columns: &[usize]) -> Vec<String> {
    let characters: Vec<char> = line.chars().collect();
    let mut fields: Vec<String> = Vec::with_capacity(columns.len());

    for (index, start) in columns.iter().copied().enumerate() {
        let end = columns.get(index + 1).copied().unwrap_or(characters.len());
        if start >= characters.len() {
            fields.push(String::new());
            continue;
        }

        let slice: String = characters[start..end.min(characters.len())]
            .iter()
            .collect();
        fields.push(slice.trim().to_owned());
    }

    fields
}

/// Splits `frida-ps -ai` output into applications, sorted by name then package.
///
/// The table is `PID  Name  Identifier`, and on iOS the display name may be CJK:
///
/// ```text
///  PID  Name             Identifier
/// ----  ---------------  --------------------------------------------
///  620  Chrome           com.google.chrome.ios
///  614  地图               com.apple.Maps
/// ```
///
/// `地图` occupies two display columns per character, so the dashed divider's
/// offsets do **not** line up with the row. The pid and the bundle identifier are
/// therefore taken from the ends — the identifier never contains a space — and
/// everything between them is the name.
pub(super) fn parse_frida_apps(output: &str, include_system: bool) -> Vec<AppEntry> {
    let mut apps: Vec<AppEntry> = Vec::new();

    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || is_frida_ps_chrome(line) {
            continue;
        }

        let mut tokens = line.split_whitespace();
        let Some(pid) = tokens.next() else {
            continue;
        };
        if !is_app_pid(pid) {
            continue;
        }

        // The identifier is the only field that never contains whitespace, so it
        // is the last token; the display name is whatever sits between.
        let Some((package, name)) = split_identifier(line) else {
            continue;
        };

        let system = is_system_package(&package);
        if system && !include_system {
            continue;
        }

        apps.push(AppEntry {
            package: package.clone(),
            path: None,
            name: if name.is_empty() { package } else { name },
            system,
        });
    }

    apps.sort_by(|left, right| {
        left.name
            .to_lowercase()
            .cmp(&right.name.to_lowercase())
            .then_with(|| left.package.cmp(&right.package))
    });
    apps
}

/// Whether a first token is a `frida-ps` pid column value.
fn is_app_pid(token: &str) -> bool {
    token == "-" || (!token.is_empty() && token.chars().all(|c| c.is_ascii_digit()))
}

/// Splits one `frida-ps -ai` row into its bundle identifier and display name.
fn split_identifier(line: &str) -> Option<(String, String)> {
    let (index, separator) = line
        .char_indices()
        .rev()
        .find(|(_, character)| character.is_whitespace())?;
    let identifier_start = index + separator.len_utf8();

    let package = line[identifier_start..].trim();
    if package.is_empty() || package == "-" {
        return None;
    }

    let rest = line[..identifier_start].trim_end();
    let name_start = rest
        .char_indices()
        .find(|(_, c)| c.is_whitespace())
        .map(|(index, c)| index + c.len_utf8())?;
    let name = rest[name_start..].trim();

    Some((package.to_owned(), name.to_owned()))
}

/// Whether a bundle identifier belongs to the operating system image.
fn is_system_package(package: &str) -> bool {
    package.starts_with("com.apple.")
        || package.starts_with("com.android.")
        || package.starts_with("android.")
}

/// Splits `ps` / `ps -A` output into processes, sorted by name then pid.
///
/// Column order is read from the header rather than assumed: `ps` on older
/// Android prints `USER PID PPID VSIZE RSS WCHAN PC NAME`, `ps -A` on newer
/// builds prints `USER PID PPID VSZ RSS WCHAN ADDR S NAME`, and a toybox build
/// may print `PID USER NAME`. Only `PID` is mandatory.
pub(super) fn parse_processes(output: &str) -> Vec<ProcessInfo> {
    let Some(header_index) = output.lines().position(|line| {
        line.split_whitespace()
            .any(|field| field.eq_ignore_ascii_case("PID"))
    }) else {
        return Vec::new();
    };

    let header: Vec<&str> = output
        .lines()
        .nth(header_index)
        .unwrap_or_default()
        .split_whitespace()
        .collect();

    let Some(pid_index) = column(&header, &["PID"]) else {
        return Vec::new();
    };
    let user_index = column(&header, &["USER", "UID"]);
    let name_index =
        column(&header, &["NAME", "ARGS", "CMDLINE", "CMD"]).unwrap_or(header.len() - 1);

    let mut processes: Vec<ProcessInfo> = Vec::new();

    for line in output.lines().skip(header_index + 1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() <= pid_index || fields.len() <= name_index {
            continue;
        }

        let Ok(pid) = fields[pid_index].parse::<u32>() else {
            continue;
        };

        let name = fields[name_index..].join(" ");
        let package = package_from_process_name(&name);

        processes.push(ProcessInfo {
            pid,
            user: user_index
                .filter(|index| *index < fields.len())
                .map(|index| fields[index].to_owned()),
            name,
            package,
        });
    }

    processes.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.pid.cmp(&right.pid))
    });
    processes
}

/// Splits `frida-ps` output into processes, sorted by name then pid.
///
/// `frida-ps` prints a fixed two-column table with a header and a dashed divider:
///
/// ```text
///      PID  Name
///   1234  com.example.app
/// ```
///
/// A name may contain spaces (`Google Play Services`), so a row is split after
/// the pid — the first whitespace run — rather than on whitespace. The pid is the
/// one mandatory column: a row without it is a diagnostic line, not a process.
/// `user` is always `None`, because the tool does not print one.
pub(super) fn parse_frida_ps(output: &str) -> Vec<ProcessInfo> {
    let mut processes: Vec<ProcessInfo> = Vec::new();

    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || is_frida_ps_chrome(line) {
            continue;
        }

        let Some((pid, name)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = pid.trim().parse::<u32>() else {
            continue;
        };

        let name = name.trim();
        if name.is_empty() {
            continue;
        }

        processes.push(ProcessInfo {
            pid,
            user: None,
            package: package_from_process_name(name),
            name: name.to_owned(),
        });
    }

    processes.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.pid.cmp(&right.pid))
    });

    processes
}

/// Whether a `frida-ps` / `frida-ps -ai` line is its header or the dashed
/// divider under it.
fn is_frida_ps_chrome(line: &str) -> bool {
    if line
        .split_whitespace()
        .next()
        .is_some_and(|field| field.eq_ignore_ascii_case("PID"))
    {
        return true;
    }

    line.contains('-')
        && line
            .chars()
            .all(|character| character == '-' || character.is_whitespace())
}

/// Index of the first header column matching any of `names`, case-insensitively.
fn column(header: &[&str], names: &[&str]) -> Option<usize> {
    header
        .iter()
        .position(|field| names.iter().any(|name| field.eq_ignore_ascii_case(name)))
}

/// Extracts the owning package from a process name, or `None` when there is none.
///
/// Android process names are rich: `com.example` for an app, `com.example:remote`
/// for a service in its own process, `/system/bin/surfaceflinger` for a native
/// daemon, and `com.example/com.example.MainActivity` for an `am` invocation.
pub(super) fn package_from_process_name(name: &str) -> Option<String> {
    let mut name = name.trim();
    if name.is_empty() {
        return None;
    }

    // A command line keeps its arguments after the executable.
    if name.contains(' ') {
        name = name.split_whitespace().next().unwrap_or_default();
    }
    // A fully qualified component keeps the package before the `/`.
    if let Some((package, _)) = name.split_once('/') {
        name = package;
    }
    // A private process keeps the package before the colon.
    if let Some((package, _)) = name.split_once(':') {
        if package.contains('.') {
            return Some(package.to_owned());
        }
    }

    name.contains('.').then(|| name.to_owned())
}

/// Reads the pids out of `ps ... | grep frida-server` output.
///
/// The pid is not always in a fixed column (`ps` variants differ), so each line
/// contributes its first integer field, and a repeated pid is reported once.
pub(super) fn parse_server_pids(output: &str) -> Vec<String> {
    let mut pids: Vec<String> = Vec::new();

    for line in output.lines() {
        if !line.to_ascii_lowercase().contains("frida-server") {
            continue;
        }

        let Some(pid) = line
            .split_whitespace()
            .find(|field| field.chars().all(|c| c.is_ascii_digit()) && !field.is_empty())
        else {
            continue;
        };

        if !pids.iter().any(|known| known == pid) {
            pids.push(pid.to_owned());
        }
    }

    pids
}

/// The first line of `text` that holds anything but whitespace.
pub(super) fn first_non_empty_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or_default()
        .to_owned()
}

/// Normalises a version string for comparison.
///
/// `frida-server --version` prints `17.16.4` and `frida --version` may print
/// `17.16.4`, so only the cosmetic leading `v` and surrounding whitespace are
/// removed. Nothing else is rewritten: `17.16.40` must not pass for `17.16.4`.
pub(super) fn normalize_version(raw: &str) -> String {
    let version = first_non_empty_line(raw);
    let version = version.trim();

    match version.strip_prefix(['v', 'V']) {
        Some(rest) => rest.trim().to_owned(),
        None => version.to_owned(),
    }
}

/// Whether `actual` equals `expected` under [`normalize_version`].
///
/// An empty side never matches: "no version" is not a version.
pub(super) fn versions_match(actual: &str, expected: &str) -> bool {
    let actual = normalize_version(actual);
    let expected = normalize_version(expected);

    !actual.is_empty() && !expected.is_empty() && actual == expected
}

/// Rejects `actual` when it does not equal `expected` exactly.
pub(super) fn require_version(actual: &str, expected: &str, path: &str) -> Result<(), AppError> {
    let expected = normalize_version(expected);
    if expected.is_empty() {
        return Ok(());
    }

    if versions_match(actual, &expected) {
        return Ok(());
    }

    let actual = normalize_version(actual);
    let actual = if actual.is_empty() {
        "unknown".to_owned()
    } else {
        actual
    };

    Err(AppError::new(
        ErrorCode::ServerVersionMismatch,
        format!("The device server is {actual} but the desktop CLI is {expected}"),
    )
    .with_detail(format!("{path} reported {actual}")))
}

/// Validates a remote path and applies the default when none was given.
///
/// The rule is an allowlist, not a blocklist: letters, digits, `/`, `.`, `_`,
/// and `-` only. Every shell metacharacter — `;`, `|`, `$`, backtick, quote,
/// space, glob — is therefore rejected by construction, which is what stops a
/// device-side path from becoming a device-side command. `/` alone is refused:
/// a server binary cannot be the root directory.
pub(super) fn normalize_remote_path(value: Option<&str>) -> Result<String, AppError> {
    let path = value.map(str::trim).filter(|path| !path.is_empty());
    let path = path.unwrap_or(DEFAULT_SERVER_PATH);

    let path = if path == "/" {
        path.to_owned()
    } else {
        path.trim_end_matches('/').to_owned()
    };

    if !is_safe_remote_path(&path) || path == "/" {
        return Err(AppError::new(
            ErrorCode::Internal,
            format!("The device path {path} is not safe to use"),
        )
        .with_detail("only letters, digits, '/', '.', '_', and '-' are allowed"));
    }

    Ok(path)
}

/// Whether `path` is an absolute path made only of characters this module allows.
pub(super) fn is_safe_remote_path(path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }

    path.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
}

/// Wraps `value` in single quotes for the device's shell.
pub(super) fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// Deduplicates strings while keeping the first occurrence order.
pub(super) fn unique(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut result: Vec<String> = Vec::new();

    for value in values {
        let value = value.trim().to_owned();
        if value.is_empty() || result.contains(&value) {
            continue;
        }
        result.push(value);
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devices_l_parses_serial_state_and_attributes_in_serial_order() {
        let output = "List of devices attached\r\n\
             R58M1234AB          device usb:1-1 product:beyond1q model:SM_G973F device:beyond1 transport_id:3\r\n\
             192.168.1.31:5555   device product:redfin model:Pixel_5 device:redfin transport_id:4\r\n\
             emulator-5554       offline transport_id:1\r\n\
             \r\n";

        let devices = parse_devices(output);

        assert_eq!(devices.len(), 3);
        assert_eq!(
            devices
                .iter()
                .map(|d| d.serial.as_str())
                .collect::<Vec<_>>(),
            ["192.168.1.31:5555", "R58M1234AB", "emulator-5554"]
        );

        let pixel = &devices[0];
        assert!(pixel.is_authorized);
        assert_eq!(pixel.model.as_deref(), Some("Pixel_5"));
        assert_eq!(pixel.product.as_deref(), Some("redfin"));
        assert_eq!(pixel.transport_id.as_deref(), Some("4"));

        let offline = &devices[2];
        assert!(!offline.is_authorized);
        assert_eq!(offline.state, "offline");
        assert_eq!(offline.model, None);
        assert_eq!(offline.product, None);
    }

    #[test]
    fn devices_l_reports_an_unauthorized_transport_verbatim() {
        let devices = parse_devices("List of devices attached\nR58M1234AB\tunauthorized usb:1-1\n");

        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].state, "unauthorized");
        assert!(!devices[0].is_authorized);
    }

    #[test]
    fn devices_l_ignores_daemon_chatter_and_headers() {
        let output = "* daemon not running; starting now at tcp:5037\n\
             * daemon started successfully\n\
             adb server version (41) doesn't match this client (39); killing...\n\
             List of devices attached\n\
             R58M1234AB\tdevice\n";

        let devices = parse_devices(output);

        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].serial, "R58M1234AB");
    }

    #[test]
    fn pm_list_packages_splits_at_the_last_separator_and_flags_system_apps() {
        let output = "package:/data/app/~~kQ2v1A==/com.example.app-8fJ1w==/base.apk=com.example.app\n\
             package:/system/app/Settings/Settings.apk=com.android.settings\n\
             package:/data/app/~~m1==/org.telegram.messenger-1==/base.apk=org.telegram.messenger\n\
             package:/product/priv-app/PixelLauncher/PixelLauncher.apk=com.google.android.apps.nexuslauncher\n";

        let apps = parse_packages(output);

        assert_eq!(apps.len(), 4);
        assert_eq!(
            apps.iter()
                .map(|app| app.package.as_str())
                .collect::<Vec<_>>(),
            [
                "com.android.settings",
                "com.example.app",
                "com.google.android.apps.nexuslauncher",
                "org.telegram.messenger",
            ]
        );

        let example = apps
            .iter()
            .find(|app| app.package == "com.example.app")
            .expect("the third-party app");
        assert!(!example.system, "a /data/app row is a third-party app");
        assert_eq!(
            example.path.as_deref(),
            Some("/data/app/~~kQ2v1A==/com.example.app-8fJ1w==/base.apk"),
            "the `=` characters inside the path must survive the split"
        );
        assert_eq!(example.name, "com.example.app");

        assert!(
            apps.iter()
                .find(|app| app.package == "com.android.settings")
                .expect("the system app")
                .system
        );
    }

    #[test]
    fn pm_list_packages_keeps_a_row_without_a_path() {
        let apps = parse_packages("package:com.example\n");

        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].package, "com.example");
        assert_eq!(apps[0].path, None);
        assert!(apps[0].system);
    }

    #[test]
    fn ps_a_maps_columns_from_the_header() {
        let output = "USER           PID  PPID     VSZ    RSS WCHAN            ADDR S NAME\n\
             root             1     0 1234567  12345 0                   0 S init\n\
             u0_a123       4321   700 2345678  98765 0                   0 S com.example.app\n\
             u0_a124       4322   700 2345678  98765 0                   0 S com.example.app:remote\n";

        let processes = parse_processes(output);

        assert_eq!(processes.len(), 3);
        assert_eq!(
            processes
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            ["com.example.app", "com.example.app:remote", "init"]
        );

        let example = &processes[0];
        assert_eq!(example.pid, 4321);
        assert_eq!(example.user.as_deref(), Some("u0_a123"));
        assert_eq!(example.package.as_deref(), Some("com.example.app"));
        assert_eq!(processes[1].package.as_deref(), Some("com.example.app"));
        assert_eq!(processes[2].package, None, "`init` belongs to no package");
    }

    #[test]
    fn ps_without_a_leading_u_column_maps_pid_user_name() {
        let output = "PID   USER      NAME\n\
             1     root      init\n\
             205   u0_a10    com.android.systemui\n";

        let processes = parse_processes(output);

        assert_eq!(processes.len(), 2);
        assert_eq!(processes[0].name, "com.android.systemui");
        assert_eq!(processes[0].pid, 205);
        assert_eq!(processes[0].user.as_deref(), Some("u0_a10"));
        assert_eq!(processes[1].pid, 1);
        assert_eq!(processes[1].package, None);
    }

    #[test]
    fn frida_ps_reads_pid_and_a_name_that_may_contain_spaces() {
        let output = "     PID  Name\n\
             ----  ---------------------------------------------------------\n\
              205  com.android.systemui\n\
             4321  com.example.app\n\
             4400  Google Play Services\n\
             4401  /system/bin/surfaceflinger\n";

        let processes = parse_frida_ps(output);

        assert_eq!(
            processes
                .iter()
                .map(|process| (process.pid, process.name.as_str()))
                .collect::<Vec<_>>(),
            [
                (4401, "/system/bin/surfaceflinger"),
                (4400, "Google Play Services"),
                (205, "com.android.systemui"),
                (4321, "com.example.app"),
            ]
        );
        assert!(
            processes.iter().all(|process| process.user.is_none()),
            "frida-ps prints no user column"
        );
        assert_eq!(
            processes
                .iter()
                .map(|process| process.package.as_deref())
                .collect::<Vec<_>>(),
            [
                None,
                None,
                Some("com.android.systemui"),
                Some("com.example.app")
            ]
        );
    }

    #[test]
    fn frida_ps_ignores_a_header_a_divider_and_chatter() {
        let output = "     PID  Name\n\
             ----  -----\n\
             Failed to connect: no server\n\
             12    init\n";

        let processes = parse_frida_ps(output);

        assert_eq!(processes.len(), 1);
        assert_eq!(processes[0].pid, 12);
        assert_eq!(processes[0].name, "init");
        assert!(parse_frida_ps("").is_empty());
    }

    #[test]
    fn ps_name_column_may_hold_a_command_line() {
        let output = "USER PID NAME\n\
             root 900 /system/bin/surfaceflinger --flag\n";

        let processes = parse_processes(output);

        assert_eq!(processes.len(), 1);
        assert_eq!(processes[0].name, "/system/bin/surfaceflinger --flag");
        assert_eq!(
            processes[0].package, None,
            "a native daemon path is not a package"
        );
    }

    #[test]
    fn ps_without_a_pid_header_parses_nothing() {
        assert!(parse_processes("this is not ps output\n").is_empty());
        assert!(parse_processes("").is_empty());
    }

    #[test]
    fn server_pids_take_the_first_integer_of_each_matching_line() {
        let output = "root          1234     1   12345  1234 S frida-server\n\
             u0_a10        2345  1234   12345  1234 S /data/local/tmp/frida-server\n\
             root          1234  1234   12345  1234 S frida-server\n\
             root          9999  1234   12345  1234 S logcat\n";

        assert_eq!(parse_server_pids(output), ["1234", "2345"]);
        assert!(parse_server_pids("").is_empty());
    }

    #[test]
    fn versions_match_exactly_after_normalising_the_cosmetic_v_prefix() {
        assert!(versions_match("17.16.4", "17.16.4"));
        assert!(versions_match("v17.16.4\n", "17.16.4"));
        assert!(versions_match("17.16.4", "V17.16.4 "));
        assert!(!versions_match("17.16.40", "17.16.4"));
        assert!(!versions_match("17.16.4", "17.16.4.0"));
        assert!(!versions_match("", "17.16.4"));
        assert!(!versions_match("17.16.4", ""));
    }

    #[test]
    fn require_version_refuses_a_different_or_missing_version() {
        assert!(require_version("17.16.4", "17.16.4", "/data/local/tmp/frida-server").is_ok());
        assert!(require_version("17.16.4", "", "/data/local/tmp/frida-server").is_ok());

        let error = require_version("17.16.0", "17.16.4", "/data/local/tmp/frida-server")
            .expect_err("a different version is refused");
        assert_eq!(error.code, ErrorCode::ServerVersionMismatch);
        assert!(error.message.contains("17.16.0"), "{}", error.message);

        let error = require_version("", "17.16.4", "/data/local/tmp/frida-server")
            .expect_err("an unknown version is refused");
        assert!(error.message.contains("unknown"), "{}", error.message);
    }

    #[test]
    fn remote_paths_accept_only_an_absolute_allowlisted_path() {
        assert_eq!(
            normalize_remote_path(None).expect("the default path is safe"),
            DEFAULT_SERVER_PATH
        );
        assert_eq!(
            normalize_remote_path(Some("  /data/local/tmp/frida-server/ "))
                .expect("trailing slash"),
            DEFAULT_SERVER_PATH
        );

        for unsafe_path in [
            "/data/local/tmp/frida-server; reboot",
            "/data/local/tmp/$(id)",
            "/data/local/tmp/frida-server|sh",
            "/data/local/tmp/frida-server'",
            "/data/local/tmp/frida server",
            "data/local/tmp/frida-server",
            "/",
            "/data/local/tmp/*",
        ] {
            let error =
                normalize_remote_path(Some(unsafe_path)).expect_err("an unsafe path is refused");
            assert_eq!(error.code, ErrorCode::Internal, "{unsafe_path}");
            assert!(
                error.message.contains(unsafe_path.trim()),
                "the message must name the refused path: {}",
                error.message
            );
        }
    }

    #[test]
    fn shell_quoting_survives_a_quote_inside_the_value() {
        assert_eq!(
            shell_quote("/data/local/tmp/frida-server"),
            "'/data/local/tmp/frida-server'"
        );
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
    }

    /// A `frida-ls-devices` divider whose column offsets the rows below repeat.
    const LS_DIVIDER: &str = "------------------  ----  -----------------  --------------------";

    /// One `frida-ls-devices` row, padded to the divider's column offsets.
    fn ls_row(id: &str, kind: &str, name: &str, os: &str) -> String {
        format!("{id:<18}  {kind:<4}  {name:<17}  {os}")
    }

    #[test]
    fn frida_ls_devices_keeps_usb_devices_and_reads_the_ios_columns() {
        let output = format!(
            "Id                  Type  Name               OS\n{LS_DIVIDER}\n{}\n{}\n{}",
            ls_row("local", "local", "Local System", "Windows 11"),
            ls_row("socket", "socket", "Ubuntu", "Linux"),
            ls_row(
                "3c2f9e8b1a2b3c4d",
                "usb",
                "iPhone 14 Pro Max",
                "iPhone OS 16.5.1"
            ),
        );

        let devices = parse_frida_ls_devices(&output);

        assert_eq!(
            devices.len(),
            1,
            "the host and network rows are not devices"
        );
        let phone = &devices[0];
        assert_eq!(phone.serial, "3c2f9e8b1a2b3c4d");
        assert_eq!(
            phone.model.as_deref(),
            Some("iPhone 14 Pro Max"),
            "a multi-word name must survive the column split"
        );
        assert_eq!(
            phone.os_version.as_deref(),
            Some("iPhone OS 16.5.1"),
            "a multi-word OS must survive the column split"
        );
        assert_eq!(phone.platform, DevicePlatform::Ios);
        assert_eq!(phone.state, "device");
        assert!(phone.is_authorized);
        assert_eq!(phone.transport_id, None);
        assert_eq!(phone.label(), "iPhone 14 Pro Max");
    }

    #[test]
    fn frida_ls_devices_reads_an_ipad_and_an_android_row() {
        let output = format!(
            "{LS_DIVIDER}\n{}\n{}",
            ls_row("a1b2c3d4", "usb", "iPad Pro", "iOS 17.0"),
            ls_row("emulator01", "usb", "Pixel 5", "Android 11"),
        );

        let devices = parse_frida_ls_devices(&output);

        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].serial, "a1b2c3d4");
        assert_eq!(devices[0].platform, DevicePlatform::Ios);
        assert_eq!(devices[1].platform, DevicePlatform::Android);
    }

    #[test]
    fn frida_ls_devices_ignores_output_without_a_table() {
        assert!(parse_frida_ls_devices("").is_empty());
        assert!(parse_frida_ls_devices("Failed to connect to the device manager").is_empty());
        assert!(
            parse_frida_ls_devices("Id  Type  Name  OS\n").is_empty(),
            "a header with no divider and no rows parses nothing"
        );
    }

    /// The real `frida-ps -ai` output observed on an iPhone SE3 (iOS 16.3.1).
    fn iphone_apps_listing() -> String {
        " PID  Name             Identifier\n\
         ----  ---------------  --------------------------------------------\n\
          620  Chrome           com.google.chrome.ios\n\
          614  地图               com.apple.Maps\n\
            -  备忘录              com.apple.mobilenotes\n\
          700  微信               com.tencent.xin\n\
          800  巨魔注入器         com.trollstore.app\n"
            .to_owned()
    }

    #[test]
    fn frida_apps_reads_cjk_names_and_drops_system_bundles() {
        let apps = parse_frida_apps(&iphone_apps_listing(), false);

        assert_eq!(
            apps.iter()
                .map(|app| (app.name.as_str(), app.package.as_str()))
                .collect::<Vec<_>>(),
            [
                ("Chrome", "com.google.chrome.ios"),
                ("巨魔注入器", "com.trollstore.app"),
                ("微信", "com.tencent.xin"),
            ],
            "a double-width display name must not shift the identifier"
        );
        assert!(apps.iter().all(|app| !app.system));
        assert!(
            apps.iter().all(|app| app.path.is_none()),
            "an iOS bundle has no APK path"
        );
    }

    #[test]
    fn frida_apps_keeps_system_bundles_when_asked_and_sorts_by_name() {
        let apps = parse_frida_apps(&iphone_apps_listing(), true);

        assert_eq!(
            apps.iter().map(|app| app.name.as_str()).collect::<Vec<_>>(),
            ["Chrome", "地图", "备忘录", "巨魔注入器", "微信"]
        );
        assert_eq!(
            apps.iter()
                .filter(|app| app.system)
                .map(|app| app.package.as_str())
                .collect::<Vec<_>>(),
            ["com.apple.Maps", "com.apple.mobilenotes"]
        );
    }

    #[test]
    fn frida_apps_ignores_the_header_the_divider_and_chatter() {
        let output = " PID  Name  Identifier\n\
             ----  ----  ----------\n\
             Failed to connect: no server\n\
             12    init  com.example.app\n";

        let apps = parse_frida_apps(output, true);

        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].package, "com.example.app");
        assert_eq!(apps[0].name, "init");
        assert!(parse_frida_apps("", true).is_empty());
    }

    #[test]
    fn frida_apps_treats_an_android_system_package_as_system() {
        let output = " PID  Name      Identifier\n\
             ----  --------  ------------------\n\
             10    Settings  com.android.settings\n\
             11    Shell     com.android.shell\n\
             12    Custom    org.example.app\n";

        let third_party = parse_frida_apps(output, false);
        assert_eq!(
            third_party
                .iter()
                .map(|app| app.package.as_str())
                .collect::<Vec<_>>(),
            ["org.example.app"]
        );

        let all = parse_frida_apps(output, true);
        assert_eq!(all.len(), 3);
        assert_eq!(all.iter().filter(|app| app.system).count(), 2);
    }

    #[test]
    fn unique_keeps_first_occurrence_order_and_drops_blanks() {
        assert_eq!(
            unique([
                " /a".to_owned(),
                "/b ".to_owned(),
                "/a".to_owned(),
                String::new()
            ]),
            ["/a", "/b"]
        );
    }
}
