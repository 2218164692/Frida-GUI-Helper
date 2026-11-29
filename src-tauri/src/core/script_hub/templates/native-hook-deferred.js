/*
@frida-gui
{"name":"Deferred native hook","description":"Attach to one native export the moment its library is mapped, with no polling, and optionally print a symbolic backtrace for every call.","parameters":[{"name":"moduleName","label":"Module","type":"string","required":true,"default":"libc.so"},{"name":"exportName","label":"Export","type":"string","required":true,"default":"open"},{"name":"printBacktrace","label":"Print backtrace","type":"boolean","default":true}]}
*/
const moduleName = {{moduleName}};
const exportName = {{exportName}};
const printBacktrace = {{printBacktrace}};

hookNowOrOnLoad(moduleName, function (mod) {
    try {
        const target = mod.getExportByName(exportName);
        console.log("[deferred] hooking " + moduleName + "!" + exportName + " @ " + target);

        Interceptor.attach(target, {
            onEnter(args) {
                console.log("[deferred] " + exportName + " called");
                if (!printBacktrace) {
                    return;
                }
                const frames = Thread.backtrace(this.context, Backtracer.ACCURATE)
                    .map(function (address) {
                        return "    " + DebugSymbol.fromAddress(address);
                    })
                    .join("\n");
                console.log("[deferred] backtrace:\n" + frames);
            },
            onLeave(retval) {
                console.log("[deferred] " + exportName + " returned " + retval);
            }
        });
    } catch (err) {
        console.log("[deferred] hook failed: " + err);
    }
});
