/*
@frida-gui
{"name":"DEX memory dump","description":"Scan readable memory for the DEX magic, read each header's file_size, and write the match to a directory on the device.","parameters":[{"name":"outputDir","label":"Output directory","type":"string","required":true,"default":"/data/local/tmp/frida-dexdump"},{"name":"maxDexSize","label":"Max bytes per DEX","type":"number","required":true,"default":67108864},{"name":"maxDumps","label":"Max dumps","type":"number","required":true,"default":8},{"name":"pattern","label":"DEX signature","type":"string","required":true,"default":"64 65 78 0a 30 ?? ?? 00"}]}
*/
const outputDir = {{outputDir}};
const maxDexSize = {{maxDexSize}};
const maxDumps = {{maxDumps}};
const pattern = {{pattern}};

function ensureDir(path) {
    try {
        const mkdirPtr = Module.getGlobalExportByName("mkdir");
        const mkdir = new NativeFunction(mkdirPtr, "int", ["pointer", "int"]);
        const result = mkdir(Memory.allocUtf8String(path), 0x1ff);
        if (result !== 0) {
            console.log("[dexdump] mkdir(" + path + ") returned " + result + ", continuing");
        }
    } catch (err) {
        console.log("[dexdump] mkdir skipped: " + err);
    }
}

ensureDir(outputDir);

let dumped = 0;
const seen = new Set();

function dumpAt(address) {
    const key = address.toString();
    if (seen.has(key) || dumped >= maxDumps) {
        return;
    }
    seen.add(key);

    try {
        // DEX header: magic(8) checksum(4) signature(20) file_size(4) at 0x20.
        const dexSize = address.add(0x20).readU32();
        if (dexSize <= 0x70 || dexSize > maxDexSize) {
            console.log("[dexdump] suspicious size " + dexSize + " at " + address);
            return;
        }

        const path = outputDir + "/classes-" + dumped + "-" + address + ".dex";
        const file = new File(path, "wb");
        try {
            file.write(address.readByteArray(dexSize));
            file.flush();
        } finally {
            file.close();
        }
        dumped += 1;
        console.log("[dexdump] wrote " + dexSize + " bytes to " + path);
    } catch (err) {
        console.log("[dexdump] failed at " + address + ": " + err);
    }
}

Process.enumerateRanges({ protection: "r--", coalesce: true }).forEach(function (range) {
    if (dumped >= maxDumps) {
        return;
    }
    try {
        Memory.scan(range.base, range.size, pattern, {
            onMatch(address) {
                dumpAt(address);
                if (dumped >= maxDumps) {
                    return "stop";
                }
            },
            onError(reason) {
                console.log("[dexdump] scan error at " + range.base + ": " + reason);
            },
            onComplete() {}
        });
    } catch (err) {
        console.log("[dexdump] skipped range " + range.base + ": " + err);
    }
});

console.log("[dexdump] scan submitted, " + dumped + " file(s) written so far");
