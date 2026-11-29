//! Frida Script Hub: the curated, versioned template catalog (ARCHITECTURE §4.10).
//!
//! A template is data: an id, the copy the hub shows, the `@frida-gui` schema its
//! source declares, and the source itself. [`ScriptHub::list`] returns all of
//! them; [`ScriptHub::get`] returns one. Growing the hub is a row in the table
//! plus one embedded asset — never a new branch anywhere else.
//!
//! Three properties are load-bearing and tested below, because a catalog is
//! exactly the kind of data that rots silently:
//!
//! - **Every source parses and renders.** [`crate::core::script_params`] reads the
//!   declared schema at call time and the template must render with its own
//!   defaults alone, so the form in the UI and the source in the editor cannot
//!   disagree about a placeholder.
//! - **No removed API.** Every template is written against the Frida 16/17
//!   spelling — `Module.findGlobalExportByName`, module-instance
//!   `getExportByName`, `Process.enumerateRanges`, pointer instance
//!   read/write methods — so a script the hub ships runs on a current runtime,
//!   not on the 16 API that 17 deleted.
//! - **Self-preserving sources.** `Interceptor.replace` keeps the raw pointer it
//!   is handed, so a template that replaces an export with a `Memory.alloc` code
//!   page or a `NativeCallback` must pin that JS object in module scope; a hook
//!   callback and a hex helper that throw on `null` break the app it observes
//!   rather than the script. The regression tests below hold the two hardened
//!   templates to that rule through [`ScriptHub::get`].
//! - **Stable order.** Categories are ordered by [`CATEGORIES`] and the catalog
//!   table is authored in that order, so the hub's first paint does not move
//!   between releases. The legacy v1.0.9 ids survive verbatim, so a saved
//!   profile or a bookmark that names a template keeps resolving.
//!
//! The deferred-hook prelude (`hookNowOrOnLoad`) lives once, in
//! `script_hub/templates/loader.js`, and is prepended to the templates that need
//! it. One copy is what makes a Frida API fix land in one place; the assembled
//! source is what keeps each template runnable on its own.

use serde::Serialize;

use crate::core::script_params;

/// The Frida API generation every template in this catalog is written against.
///
/// A template that needs an API only one generation has carries its own value
/// instead; the test below refuses a value outside [`GENERATIONS`].
pub const API_GENERATION_16_17: &str = "16/17";

/// The API generations the wire field may name.
pub const GENERATIONS: &[&str] = &[API_GENERATION_16_17, "17"];

/// Category order, as the hub renders it.
///
/// Diagnostics and info probing come first because they answer "can I inject at
/// all" before a heavier hook can be blamed; security last, because those
/// templates are the ones that change what the app trusts.
pub const CATEGORIES: &[&str] = &[
    "Diagnostics",
    "Info",
    "Java",
    "Native",
    "Trace",
    "Patch",
    "Security",
];

/// The shared deferred-module-loading prelude.
const LOADER: &str = include_str!("script_hub/templates/loader.js");

/// One curated template as the wire carries it.
///
/// `source` is owned because a template that needs the loader has it prepended at
/// load; every other field is a slice of the compiled-in catalog. Field order is
/// the rendering order of the wire object and the frontend's declaration order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptTemplate {
    /// Stable kebab-case key; the legacy v1.0.9 ids are kept verbatim.
    pub id: &'static str,
    /// Display name.
    pub name: &'static str,
    /// One of [`CATEGORIES`].
    pub category: &'static str,
    /// One sentence: what it does and when to reach for it.
    pub description: &'static str,
    /// API generation the source is written against.
    pub api_generation: &'static str,
    /// Free-form filter keywords, never shown as body copy.
    pub tags: &'static [&'static str],
    /// Executable Frida script, including its `@frida-gui` block.
    pub source: String,
    /// How many inputs the declared schema has; derived, never authored.
    pub parameter_count: usize,
}

/// The curated catalog.
///
/// A zero-sized type: the data is [`CATALOG`], and these two functions are the
/// module's whole interface. There is nothing to construct and nothing to
/// configure, so the hub cannot be in a half-loaded state.
pub struct ScriptHub;

impl ScriptHub {
    /// Every template, in catalog order.
    ///
    /// Parsing the schema here — rather than caching a count in the table — is
    /// what keeps `parameterCount` from drifting away from the `@frida-gui`
    /// block it describes. Fourteen short sources are cheap to read.
    #[must_use]
    pub fn list() -> Vec<ScriptTemplate> {
        CATALOG.iter().map(Entry::template).collect()
    }

    /// One template by id, or `None` when the hub does not ship it.
    ///
    /// A stale bookmark or a profile that names a retired template resolves to
    /// `None` rather than to a different template, so the caller can say the
    /// template is gone instead of running the wrong script.
    #[must_use]
    pub fn get(id: &str) -> Option<ScriptTemplate> {
        CATALOG
            .iter()
            .find(|entry| entry.id == id)
            .map(Entry::template)
    }
}

/// One row of the catalog table.
struct Entry {
    id: &'static str,
    name: &'static str,
    category: &'static str,
    description: &'static str,
    tags: &'static [&'static str],
    body: &'static str,
    /// Whether [`LOADER`] is prepended to [`Entry::body`].
    loader: bool,
}

impl Entry {
    fn template(&self) -> ScriptTemplate {
        let source = if self.loader {
            format!("{LOADER}\n{}", self.body)
        } else {
            self.body.to_owned()
        };

        ScriptTemplate {
            id: self.id,
            name: self.name,
            category: self.category,
            description: self.description,
            api_generation: API_GENERATION_16_17,
            tags: self.tags,
            parameter_count: parameter_count(&source),
            source,
        }
    }
}

/// The number of parameters the source's `@frida-gui` block declares.
///
/// A template that stopped parsing reports zero inputs instead of failing the
/// whole hub: the list still renders, and `every_template_parses` fails the build
/// before that can ship.
fn parameter_count(source: &str) -> usize {
    script_params::parse(source)
        .ok()
        .flatten()
        .map_or(0, |metadata| metadata.parameters.len())
}

/// Every template, grouped by [`CATEGORIES`] and authored in catalog order.
const CATALOG: &[Entry] = &[
    Entry {
        id: "connection-probe",
        name: "Connection probe",
        category: "Diagnostics",
        description: "Print the process and runtime identity without hooking anything, to confirm the injection path works.",
        tags: &["probe", "diagnostics", "smoke-test"],
        body: include_str!("script_hub/templates/connection-probe.js"),
        loader: false,
    },
    Entry {
        id: "java-probe",
        name: "Java runtime probe",
        category: "Diagnostics",
        description: "Enter Java.perform and read the current package name, to separate a dead ART bridge from a wrong target.",
        tags: &["probe", "java", "diagnostics"],
        body: include_str!("script_hub/templates/java-probe.js"),
        loader: false,
    },
    Entry {
        id: "loaded-classes",
        name: "Loaded class enumeration",
        category: "Info",
        description: "Print the classes the Java runtime has loaded, optionally filtered by a name fragment.",
        tags: &["java", "enumerate", "classes"],
        body: include_str!("script_hub/templates/loaded-classes.js"),
        loader: false,
    },
    Entry {
        id: "intent-monitor",
        name: "Intent monitor",
        category: "Info",
        description: "Log the action, data, component, and extras of every Intent an Activity or ContextWrapper starts.",
        tags: &["java", "intent", "android"],
        body: include_str!("script_hub/templates/intent-monitor.js"),
        loader: false,
    },
    Entry {
        id: "java-method-hook",
        name: "Java method hook",
        category: "Java",
        description: "Hook every overload of one Java method, log its arguments, and choose whether the original still runs.",
        tags: &["java", "hook", "arguments"],
        body: include_str!("script_hub/templates/java-method-hook.js"),
        loader: false,
    },
    Entry {
        id: "java-register-class",
        name: "Java.registerClass",
        category: "Java",
        description: "Create a Java class at run time to satisfy an interface the app already expects: a callback or a permissive TrustManager.",
        tags: &["java", "registerClass", "callback"],
        body: include_str!("script_hub/templates/java-register-class.js"),
        loader: false,
    },
    Entry {
        id: "native-hook-deferred",
        name: "Deferred native hook",
        category: "Native",
        description: "Attach to one native export the moment its library is mapped, with no polling, and optionally print a symbolic backtrace.",
        tags: &["native", "hookNowOrOnLoad", "backtrace"],
        body: include_str!("script_hub/templates/native-hook-deferred.js"),
        loader: true,
    },
    Entry {
        id: "memory-scan-patch",
        name: "Memory scan and patch",
        category: "Native",
        description: "Scan one module or every readable range for a byte pattern, then optionally patch a fixed offset in each hit.",
        tags: &["native", "memory", "patch", "scan"],
        body: include_str!("script_hub/templates/memory-scan-patch.js"),
        loader: true,
    },
    Entry {
        id: "dex-memory-dump",
        name: "DEX memory dump",
        category: "Native",
        description: "Scan readable memory for the DEX magic, read each header's file_size, and write the match to a directory on the device.",
        tags: &["native", "dex", "dump", "unpack"],
        body: include_str!("script_hub/templates/dex-memory-dump.js"),
        loader: false,
    },
    Entry {
        id: "nativefunction-rpc",
        name: "NativeFunction and RPC",
        category: "Native",
        description: "Wrap one native export as a local callable, verify it locally, and expose it to the host through rpc.exports.",
        tags: &["native", "nativefunction", "rpc"],
        body: include_str!("script_hub/templates/nativefunction-rpc.js"),
        loader: true,
    },
    Entry {
        id: "stalker-native-trace",
        name: "Stalker native trace",
        category: "Trace",
        description: "Follow the thread that enters one exported function and print a call summary once the trace window closes.",
        tags: &["native", "stalker", "trace"],
        body: include_str!("script_hub/templates/stalker-native-trace.js"),
        loader: true,
    },
    Entry {
        id: "interceptor-replace-writer",
        name: "Interceptor.replace and writer",
        category: "Patch",
        description: "Replace one native export with a thunk: a NativeCallback, or an Arm64Writer stub built in a patched code page.",
        tags: &["native", "interceptor", "replace", "arm64"],
        body: include_str!("script_hub/templates/interceptor-replace-writer.js"),
        loader: true,
    },
    Entry {
        id: "crypto-monitor",
        name: "Crypto monitor",
        category: "Security",
        description: "Log the algorithm and leading bytes of every JCA Cipher and MessageDigest operation, where keys and plaintext surface.",
        tags: &["java", "crypto", "cipher", "digest"],
        body: include_str!("script_hub/templates/crypto-monitor.js"),
        loader: false,
    },
    Entry {
        id: "ssl-pinning-basic",
        name: "SSL pinning bypass",
        category: "Security",
        description: "Cover the three pinning checks most Android apps use: Conscrypt, OkHttp's CertificatePinner, and SSLContext.init.",
        tags: &["java", "ssl", "pinning", "network"],
        body: include_str!("script_hub/templates/ssl-pinning-basic.js"),
        loader: false,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    /// The eleven templates ported from v1.0.9 `internal/scripts`.
    const LEGACY_IDS: &[&str] = &[
        "connection-probe",
        "java-probe",
        "memory-scan-patch",
        "dex-memory-dump",
        "stalker-native-trace",
        "java-register-class",
        "nativefunction-rpc",
        "interceptor-replace-writer",
        "ssl-pinning-basic",
        "intent-monitor",
        "loaded-classes",
    ];

    /// The three templates 2.0 adds on top of the legacy set.
    const MODERN_IDS: &[&str] = &["java-method-hook", "native-hook-deferred", "crypto-monitor"];

    /// Frida 16 API that Frida 17 removed, as a substring of the source.
    const REMOVED_APIS: &[&str] = &[
        "Module.findExportByName(null",
        "Module.getExportByName(null",
        "Memory.read",
        "Memory.write",
        "enumerateRangesSync",
        "enumerateModulesSync",
    ];

    fn templates() -> Vec<ScriptTemplate> {
        ScriptHub::list()
    }

    #[test]
    fn the_catalog_ships_the_legacy_and_modern_template_sets() {
        let all = templates();
        assert_eq!(all.len(), 14, "the hub ships fourteen curated templates");

        let ids: Vec<&str> = all.iter().map(|template| template.id).collect();
        for expected in LEGACY_IDS.iter().chain(MODERN_IDS) {
            assert!(
                ids.contains(expected),
                "the catalog lost the {expected} template"
            );
        }

        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len(), "a template id is used twice");
    }

    #[test]
    fn every_template_is_presentable() {
        for template in templates() {
            assert!(
                template
                    .id
                    .chars()
                    .all(|character| character.is_ascii_lowercase() || character == '-'),
                "{} must be a kebab-case key",
                template.id
            );
            assert!(
                !template.name.trim().is_empty(),
                "{} has no name",
                template.id
            );
            assert!(
                !template.description.trim().is_empty(),
                "{} has no description",
                template.id
            );
            assert!(
                !template.tags.is_empty(),
                "{} has no tags to filter on",
                template.id
            );
            assert!(
                !template.source.trim().is_empty(),
                "{} has no source",
                template.id
            );
            assert!(
                GENERATIONS.contains(&template.api_generation),
                "{} declares an unknown generation {}",
                template.id,
                template.api_generation
            );
        }
    }

    #[test]
    fn the_catalog_order_is_stable_across_categories() {
        let all = templates();
        let rank: Vec<usize> = all
            .iter()
            .map(|template| {
                CATEGORIES
                    .iter()
                    .position(|category| *category == template.category)
                    .unwrap_or_else(|| panic!("{} has an undeclared category", template.id))
            })
            .collect();

        assert!(
            rank.windows(2).all(|pair| pair[0] <= pair[1]),
            "templates must be grouped by category, in CATEGORIES order: {rank:?}"
        );

        let mut used: Vec<&str> = all.iter().map(|template| template.category).collect();
        used.dedup();
        assert_eq!(
            used, CATEGORIES,
            "every declared category must hold at least one template, in order"
        );
    }

    #[test]
    fn every_template_parses_and_renders_with_its_defaults() {
        for template in templates() {
            let metadata = script_params::parse(&template.source).unwrap_or_else(|error| {
                panic!(
                    "{} has an invalid @frida-gui block: {}",
                    template.id, error.message
                )
            });

            let declared = metadata.map_or(0, |schema| schema.parameters.len());
            assert_eq!(
                template.parameter_count, declared,
                "{} reports a parameter count the schema does not declare",
                template.id
            );

            let prepared =
                script_params::prepare(&template.source, &script_params::ParamValues::new())
                    .unwrap_or_else(|error| {
                        panic!(
                            "{} cannot render from its own defaults: {}",
                            template.id, error.message
                        )
                    });
            assert!(
                !prepared.source.contains("{{"),
                "{} left an unrendered placeholder",
                template.id
            );
        }
    }

    #[test]
    fn every_template_avoids_the_removed_frida_api() {
        for template in templates() {
            for removed in REMOVED_APIS {
                assert!(
                    !template.source.contains(removed),
                    "{} still uses the removed API {removed}",
                    template.id
                );
            }
        }
    }

    /// `Interceptor.replace` stores the raw pointer it is handed, not a JS
    /// reference, so a code page and a callback trampoline it owns are live only
    /// while the script heap still references them. Both must be pinned in
    /// module scope, before the pointer is handed over.
    #[test]
    fn the_replace_template_pins_its_native_handles_in_module_scope() {
        let template =
            ScriptHub::get("interceptor-replace-writer").expect("the replace template is shipped");
        let source = template.source.as_str();

        let retained = source
            .find("const retainedHandles = [];")
            .expect("the replace template declares no module-scope handle list");
        let replacing = source
            .find("hookNowOrOnLoad(moduleName, function (mod)")
            .expect("the replace template no longer installs its hook");
        assert!(
            retained < replacing,
            "retainedHandles must live in module scope, declared before the hook is installed"
        );

        for handle in ["code", "replacement"] {
            let pinned = source
                .find(&format!("retainedHandles.push({handle});"))
                .unwrap_or_else(|| {
                    panic!("the replace template does not retain its {handle} handle")
                });
            let handover = source
                .find(&format!("Interceptor.replace(target, {handle});"))
                .unwrap_or_else(|| {
                    panic!("the replace template no longer replaces the export with {handle}")
                });
            assert!(
                pinned < handover,
                "{handle} must be retained before Interceptor.replace() takes the raw pointer"
            );
        }
    }

    /// A Java hook runs inside the target's own Cipher and MessageDigest paths,
    /// so a `TypeError` in the hex helper breaks the app rather than the script:
    /// a keystore returning `null` and an empty buffer are both ordinary, and a
    /// zero or negative byte budget must print nothing instead of throwing.
    #[test]
    fn the_crypto_monitor_hex_helper_tolerates_null_and_empty_input() {
        let template = ScriptHub::get("crypto-monitor").expect("the crypto template is shipped");
        let source = template.source.as_str();

        let helper = source
            .find("function toHex(bytes)")
            .expect("the crypto template has no toHex helper");
        let scanning = source
            .find("let hex = \"\";")
            .expect("the crypto template no longer builds a hex string");
        let helper_body = &source[helper..];

        for (guard, label, expected) in [
            ("bytes === null || bytes === undefined", "null", "<null>"),
            ("bytes.length === 0", "empty", "<empty>"),
        ] {
            let position = source
                .find(guard)
                .unwrap_or_else(|| panic!("toHex has no {label} guard"));
            assert!(
                position > helper && position < scanning,
                "toHex must answer the {label} case before it scans a single byte"
            );
            assert!(
                helper_body.contains(&format!("return \"{expected}\";")),
                "toHex must report {expected} for the {label} case"
            );
        }

        assert!(
            helper_body.contains("Math.max(0, maxBytes)"),
            "toHex must clamp a zero or negative byte budget instead of throwing"
        );
    }

    #[test]
    fn a_template_that_calls_the_loader_carries_its_prelude() {
        let mut loading = 0;

        for template in templates() {
            if !template.source.contains("hookNowOrOnLoad(") {
                continue;
            }
            loading += 1;
            assert!(
                template
                    .source
                    .contains("function hookNowOrOnLoad(moduleName, callback)"),
                "{} calls hookNowOrOnLoad without the shared prelude",
                template.id
            );
        }

        assert_eq!(loading, 5, "five templates defer native module loading");
    }

    #[test]
    fn get_returns_the_template_list_returns() {
        let all = templates();

        for template in &all {
            let one = ScriptHub::get(template.id)
                .unwrap_or_else(|| panic!("{} is listed but not reachable", template.id));
            assert_eq!(&one, template);
        }

        assert_eq!(
            ScriptHub::get("retired-template"),
            None,
            "an unknown id must not fall back to a shipped template"
        );
    }

    #[test]
    fn a_template_serialises_camel_case_with_a_derived_parameter_count() {
        let probe = ScriptHub::get("connection-probe").expect("the probe is shipped");
        let encoded = serde_json::to_value(&probe).expect("the template serialises");
        let object = encoded.as_object().expect("the template is a JSON object");

        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "apiGeneration",
                "category",
                "description",
                "id",
                "name",
                "parameterCount",
                "source",
                "tags"
            ]
        );
        assert_eq!(object["parameterCount"], serde_json::json!(0));

        let dump = ScriptHub::get("dex-memory-dump").expect("the dump is shipped");
        let encoded = serde_json::to_value(&dump).expect("the template serialises");
        assert_eq!(encoded["parameterCount"], serde_json::json!(4));
        assert_eq!(encoded["category"], serde_json::json!("Native"));
    }
}
