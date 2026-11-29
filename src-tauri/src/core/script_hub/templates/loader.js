/*
 * Deferred native module hooking, the shared prelude for every template that
 * needs a library which may not be mapped yet.
 *
 * hookNowOrOnLoad() attaches immediately when the module is already loaded, and
 * otherwise hooks the loader's dlopen path so the callback runs on the first
 * successful load, after the library's constructors have run. Deduplication is
 * by module base rather than by path, because one library can be mapped again
 * from a different path.
 */
function hookModuleLoad(moduleName, callback) {
    const dlopen = Module.findGlobalExportByName("android_dlopen_ext")
        || Module.findGlobalExportByName("dlopen");
    if (!dlopen) {
        throw new Error("dlopen/android_dlopen_ext not found");
    }

    const hooked = new Set();
    Interceptor.attach(dlopen, {
        onEnter(args) {
            try {
                this.path = args[0].isNull() ? null : args[0].readCString();
                this.shouldHook = this.path !== null && this.path.indexOf(moduleName) !== -1;
            } catch (err) {
                this.shouldHook = false;
            }
        },
        onLeave(retval) {
            if (!this.shouldHook || retval.isNull()) {
                return;
            }
            const mod = Process.findModuleByName(moduleName);
            if (!mod) {
                return;
            }
            const key = mod.base.toString();
            if (hooked.has(key)) {
                return;
            }
            hooked.add(key);
            callback(mod);
        }
    });
    console.log("[loader] waiting for " + moduleName);
}

function hookNowOrOnLoad(moduleName, callback) {
    const mod = Process.findModuleByName(moduleName);
    if (mod) {
        callback(mod);
        return;
    }
    hookModuleLoad(moduleName, callback);
}
