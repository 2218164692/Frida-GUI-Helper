/*
@frida-gui
{"name":"Stalker native trace","description":"Follow the thread that enters one exported function and print a call summary once the trace window closes.","parameters":[{"name":"moduleName","label":"Module","type":"string","required":true,"default":"libc.so"},{"name":"exportName","label":"Export","type":"string","required":true,"default":"open"},{"name":"traceMs","label":"Trace window (ms)","type":"number","required":true,"default":1500}]}
*/
const moduleName = {{moduleName}};
const exportName = {{exportName}};
const traceMs = {{traceMs}};

const following = new Set();

hookNowOrOnLoad(moduleName, function (mod) {
    try {
        const target = mod.getExportByName(exportName);
        console.log("[stalker] target=" + moduleName + "!" + exportName + " @ " + target);

        Interceptor.attach(target, {
            onEnter(args) {
                const threadId = Process.getCurrentThreadId();
                if (following.has(threadId)) {
                    return;
                }
                following.add(threadId);
                console.log("[stalker] follow thread " + threadId);

                Stalker.follow(threadId, {
                    events: {
                        call: true,
                        ret: false,
                        exec: false,
                        block: true,
                        compile: false
                    },
                    onCallSummary(summary) {
                        console.log("[stalker] call summary=" + JSON.stringify(summary));
                    }
                });

                setTimeout(function () {
                    try {
                        Stalker.unfollow(threadId);
                        Stalker.flush();
                        Stalker.garbageCollect();
                        following.delete(threadId);
                        console.log("[stalker] unfollow thread " + threadId);
                    } catch (err) {
                        console.log("[stalker] unfollow failed: " + err);
                    }
                }, traceMs);
            }
        });
    } catch (err) {
        console.log("[stalker] hook failed: " + err);
    }
});
