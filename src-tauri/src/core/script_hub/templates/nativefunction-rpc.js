/*
@frida-gui
{"name":"NativeFunction and RPC","description":"Wrap one native export as a local callable, verify it locally, and expose it to the host through rpc.exports.","parameters":[{"name":"moduleName","label":"Module","type":"string","required":true,"default":"libc.so"},{"name":"exportName","label":"Export","type":"string","required":true,"default":"strlen"},{"name":"returnType","label":"Return type","type":"select","required":true,"default":"ulong","options":["int","uint","long","ulong","pointer"]},{"name":"sample","label":"Sample string","type":"string","required":true,"default":"frida-rpc"}]}
*/
const moduleName = {{moduleName}};
const exportName = {{exportName}};
const returnType = {{returnType}};
const sample = {{sample}};
const argTypes = ["pointer"];

hookNowOrOnLoad(moduleName, function (mod) {
    try {
        const target = mod.getExportByName(exportName);
        const nativeCall = new NativeFunction(target, returnType, argTypes);
        console.log("[rpc] target=" + moduleName + "!" + exportName + " @ " + target);

        rpc.exports = {
            call(value) {
                const argument = Memory.allocUtf8String(String(value));
                return Number(nativeCall(argument));
            }
        };

        const result = nativeCall(Memory.allocUtf8String(sample));
        console.log("[rpc] local test " + exportName + "('" + sample + "')=" + result);
    } catch (err) {
        console.log("[rpc] setup failed: " + err);
    }
});
