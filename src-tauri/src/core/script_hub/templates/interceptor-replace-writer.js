/*
@frida-gui
{"name":"Interceptor.replace and writer","description":"Replace one native export with a thunk, either a NativeCallback or an Arm64Writer stub built in a patched code page.","parameters":[{"name":"moduleName","label":"Module","type":"string","required":true,"default":"libtarget.so"},{"name":"exportName","label":"Export","type":"string","required":true,"default":"target_function"},{"name":"useArm64Writer","label":"Use Arm64Writer","type":"boolean","default":false}]}
*/
const moduleName = {{moduleName}};
const exportName = {{exportName}};
const useArm64Writer = {{useArm64Writer}};

// Interceptor.replace() keeps the raw pointer it is handed, not a JS reference,
// so an unreferenced code page or callback trampoline is free for the GC to
// collect -- and the next call into the replaced export jumps into freed memory.
// Pinning every handle in module scope keeps it alive for the script's lifetime.
const retainedHandles = [];

hookNowOrOnLoad(moduleName, function (mod) {
    try {
        const target = mod.getExportByName(exportName);
        console.log("[replace] target=" + moduleName + "!" + exportName + " @ " + target);

        if (useArm64Writer) {
            if (Process.arch !== "arm64") {
                throw new Error("Arm64Writer requires an arm64 process, current=" + Process.arch);
            }

            const code = Memory.alloc(Process.pageSize);
            retainedHandles.push(code);
            Memory.patchCode(code, 64, function (codeAddress) {
                const writer = new Arm64Writer(codeAddress, { pc: code });
                writer.putMovRegU64("x0", 0);
                writer.putRet();
                writer.flush();
            });
            Interceptor.replace(target, code);
            console.log("[replace] replaced with an Arm64Writer stub returning 0");
        } else {
            const replacement = new NativeCallback(function () {
                console.log("[replace] replacement called");
                return 0;
            }, "int", []);
            retainedHandles.push(replacement);
            Interceptor.replace(target, replacement);
            console.log("[replace] replaced with a NativeCallback returning 0");
        }
    } catch (err) {
        console.log("[replace] setup failed: " + err);
    }
});
