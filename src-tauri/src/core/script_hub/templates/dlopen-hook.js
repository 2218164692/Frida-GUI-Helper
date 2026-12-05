/*
@frida-gui
{"name":"dlopen hook","description":"Log every library the process loads through dlopen or android_dlopen_ext, with the mapped module's base, size, and path, and a hook point for the newly loaded module.","parameters":[{"name":"moduleFilter","label":"Library path contains","placeholder":"libssl","type":"string","default":""},{"name":"printBacktrace","label":"Print backtrace","type":"boolean","default":false},{"name":"maxHits","label":"Maximum hits","type":"number","default":100}]}
*/
const moduleFilter = {{moduleFilter}};
const printBacktrace = {{printBacktrace}};
const maxHits = {{maxHits}};

let hits = 0;
const seen = {};

// Every line leaves through one reporter, so the prefix and the "stop talking"
// cases live in one place rather than at each call site.
function report(line) {
    console.log("[dlopen] " + line);
}

// Called once a filtered library is actually mapped. Replace the body with the
// hook you need: attach to an export, read a global, or dump the module's ranges.
function onModuleLoaded(mod) {
    if (mod === null || mod === undefined) {
        return;
    }
    report("ready to hook " + mod.name + " base=" + mod.base + " size=" + mod.size);
}

function basename(path) {
    if (!path) {
        return "";
    }
    const slash = path.lastIndexOf("/");
    return slash === -1 ? path : path.substring(slash + 1);
}

function matchesFilter(path) {
    if (moduleFilter === "") {
        return true;
    }
    return path.indexOf(moduleFilter) !== -1;
}

function hookOpener(name) {
    // `findGlobalExportByName` is the Frida 16/17 spelling: the `null` first
    // argument form was removed in 17, and a global lookup is what a libc export
    // needs anyway.
    const target = Module.findGlobalExportByName(name);
    if (target === null) {
        report(name + " is not exported by this runtime");
        return;
    }

    const key = target.toString();
    if (seen[key] === true) {
        report(name + " is already hooked");
        return;
    }
    seen[key] = true;

    Interceptor.attach(target, {
        onEnter(args) {
            // onEnter runs before the library is mapped, so only the path is
            // read here; the module lookup has to wait for onLeave.
            this.path = args[0].isNull() ? "" : (args[0].readCString() || "");
            this.tracked = this.path !== "" && matchesFilter(this.path) && hits < maxHits;

            if (!this.tracked) {
                return;
            }
            hits += 1;
            report(name + "(" + this.path + ")");

            if (printBacktrace) {
                const frames = Thread.backtrace(this.context, Backtracer.ACCURATE)
                    .map(function (address) {
                        return "    " + DebugSymbol.fromAddress(address);
                    })
                    .join("\n");
                report("backtrace:\n" + frames);
            }
        },
        onLeave(retval) {
            if (!this.tracked) {
                return;
            }
            if (retval.isNull()) {
                report(this.path + " did not load");
                return;
            }

            const base = basename(this.path);
            const mod = Process.findModuleByName(base);
            if (mod === null || mod === undefined) {
                // A handle that resolved to nothing is worth saying out loud: the
                // library may have been loaded under another path spelling.
                report(base + " is not mapped under that name");
                return;
            }

            report(
                mod.name +
                " base=" + mod.base +
                " size=" + mod.size +
                " path=" + mod.path
            );
            onModuleLoaded(mod);
        }
    });

    report("hooked " + name + " @ " + target);
}

hookOpener("android_dlopen_ext");
hookOpener("dlopen");
