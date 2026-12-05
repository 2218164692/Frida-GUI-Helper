/*
@frida-gui
{"name":"iOS runtime & ObjC probe","description":"Print the iOS process, Frida, and Objective-C runtime facts without hooking anything, then list the loaded dylibs that match a filter.","parameters":[{"name":"moduleFilter","label":"Module filter","type":"string","default":"","placeholder":"UIKit"},{"name":"maxModules","label":"Max modules","type":"number","default":40}]}
*/
/*
 * The iOS counterpart of the connection probe.
 *
 * It answers three questions before a real hook is written: is this really an
 * iOS process, which Frida runtime is injected, and can the Objective-C runtime
 * be reached at all? On Frida 17 the `ObjC` bridge is no longer a global inside
 * the script realm, so the ObjC symbols are looked up as plain native exports —
 * which is also the only check that works on both generators.
 *
 * Every line goes through `log()`, so the template prints from one call site and
 * a future change to the prefix cannot drift between lines.
 */
const moduleFilter = {{moduleFilter}};
const maxModules = {{maxModules}};

function log(message) {
    console.log("[ios] " + message);
}

function moduleLine(mod) {
    return mod.name + " base=" + mod.base + " size=" + mod.size + " path=" + mod.path;
}

log("frida=" + Frida.version + " platform=" + Process.platform + " arch=" + Process.arch);
log("pointerSize=" + Process.pointerSize + " pageSize=" + Process.pageSize);

const main = Process.mainModule;
if (main) {
    log("mainModule name=" + main.name + " base=" + main.base + " path=" + main.path);
} else {
    log("mainModule is not reported by this runtime");
}

const hasBridge = typeof ObjC !== "undefined" && ObjC !== null && ObjC.available === true;
log("ObjC bridge global: " + (hasBridge ? "available" : "absent (Frida 17 removed it; use the native runtime)"));

["objc_msgSend", "objc_getClass", "class_copyMethodList"].forEach(function (symbol) {
    let address = null;
    try {
        address = Module.findGlobalExportByName(symbol);
    } catch (err) {
        address = null;
    }
    log(symbol + " = " + (address === null ? "not exported" : address));
});

const wanted = String(moduleFilter || "").trim().toLowerCase();
const modules = Process.enumerateModules();
const matches = modules.filter(function (mod) {
    if (wanted === "") {
        return true;
    }
    return mod.name.toLowerCase().indexOf(wanted) !== -1
        || mod.path.toLowerCase().indexOf(wanted) !== -1;
});

const limit = Math.max(0, Math.min(500, Number(maxModules) || 0));
log(matches.length + " of " + modules.length + " module(s) match \"" + wanted + "\"");

matches.slice(0, limit).forEach(function (mod) {
    log("module " + moduleLine(mod));
});

if (matches.length > limit) {
    log((matches.length - limit) + " more module(s) omitted by maxModules=" + limit);
}
