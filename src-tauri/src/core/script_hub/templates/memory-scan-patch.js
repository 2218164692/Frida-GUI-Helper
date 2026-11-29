/*
@frida-gui
{"name":"Memory scan and patch","description":"Scan one module or every readable range for a byte pattern, then optionally patch a fixed offset in each hit.","parameters":[{"name":"moduleName","label":"Module","placeholder":"libtarget.so (leave empty to scan readable ranges)","type":"string","default":""},{"name":"pattern","label":"Pattern","placeholder":"64 65 78 0a 30 ?? ?? 00","type":"string","required":true,"default":"64 65 78 0a 30 ?? ?? 00"},{"name":"maxMatches","label":"Max matches","type":"number","required":true,"default":16},{"name":"patchEnabled","label":"Patch hits","type":"boolean","default":false},{"name":"patchOffset","label":"Patch offset","type":"number","default":0}]}
*/
const moduleName = {{moduleName}};
const pattern = {{pattern}};
const maxMatches = {{maxMatches}};
const patchEnabled = {{patchEnabled}};
const patchOffset = {{patchOffset}};
const patchBytes = [0x00, 0x00, 0x80, 0xd2]; // arm64: mov x0, #0

let matches = 0;
let stopped = false;

function scanRanges(ranges) {
    for (const range of ranges) {
        if (stopped) {
            return;
        }
        try {
            Memory.scan(range.base, range.size, pattern, {
                onMatch(address, size) {
                    matches += 1;
                    console.log("[scan] match #" + matches + " at " + address + " size=" + size);
                    console.log(hexdump(address, { offset: 0, length: 96, header: true, ansi: false }));

                    if (patchEnabled) {
                        const patchAddress = address.add(patchOffset);
                        Memory.patchCode(patchAddress, patchBytes.length, function (code) {
                            code.writeByteArray(patchBytes);
                        });
                        console.log("[scan] patched " + patchAddress);
                    }

                    if (matches >= maxMatches) {
                        stopped = true;
                        return "stop";
                    }
                },
                onError(reason) {
                    console.log("[scan] error at " + range.base + ": " + reason);
                },
                onComplete() {}
            });
        } catch (err) {
            console.log("[scan] skipped range " + range.base + ": " + err);
        }
    }
    console.log("[scan] submitted scan jobs, matches are reported asynchronously");
}

if (moduleName.length > 0) {
    hookNowOrOnLoad(moduleName, function (mod) {
        console.log("[scan] scanning " + mod.name + " (" + mod.size + " bytes) at " + mod.base);
        scanRanges([{ base: mod.base, size: mod.size }]);
    });
} else {
    scanRanges(Process.enumerateRanges({ protection: "r--", coalesce: true }));
}
