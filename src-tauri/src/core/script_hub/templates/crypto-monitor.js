/*
@frida-gui
{"name":"Crypto monitor","description":"Log the algorithm and the leading bytes of every JCA Cipher and MessageDigest operation, which is where an app's keys and plaintext show up.","parameters":[{"name":"watchCipher","label":"Watch Cipher.doFinal","type":"boolean","default":true},{"name":"watchDigest","label":"Watch MessageDigest.digest","type":"boolean","default":true},{"name":"maxBytes","label":"Bytes to print","type":"number","default":32}]}
*/
const watchCipher = {{watchCipher}};
const watchDigest = {{watchDigest}};
const maxBytes = {{maxBytes}};

// Runs inside the app's own Cipher and MessageDigest paths, so it must never
// throw: a keystore that returns null and an empty buffer are both ordinary
// inputs, and a zero or negative budget must print nothing rather than crash the
// operation the hook is only supposed to observe.
function toHex(bytes) {
    if (bytes === null || bytes === undefined) {
        return "<null>";
    }
    if (bytes.length === 0) {
        return "<empty>";
    }
    const count = Math.min(bytes.length, Math.max(0, maxBytes));
    let hex = "";
    for (let index = 0; index < count; index += 1) {
        const value = bytes[index] & 0xff;
        hex += (value < 16 ? "0" : "") + value.toString(16);
    }
    return bytes.length > count ? hex + "... (" + bytes.length + " bytes)" : hex;
}

if (!Java.available) {
    console.log("[crypto] Java runtime is not available");
} else {
    Java.perform(function () {
        if (watchCipher) {
            try {
                const Cipher = Java.use("javax.crypto.Cipher");
                Cipher.doFinal.overload("[B").implementation = function (input) {
                    const algorithm = this.getAlgorithm();
                    const output = this.doFinal(input);
                    console.log("[crypto] cipher=" + algorithm + " in=" + toHex(input));
                    console.log("[crypto] cipher=" + algorithm + " out=" + toHex(output));
                    return output;
                };
                console.log("[crypto] Cipher.doFinal(byte[]) hooked");
            } catch (err) {
                console.log("[crypto] Cipher hook skipped: " + err);
            }
        }

        if (watchDigest) {
            try {
                const MessageDigest = Java.use("java.security.MessageDigest");
                MessageDigest.digest.overload("[B").implementation = function (input) {
                    console.log("[crypto] digest=" + this.getAlgorithm() + " in=" + toHex(input));
                    return this.digest(input);
                };
                MessageDigest.digest.overload().implementation = function () {
                    const algorithm = this.getAlgorithm();
                    const output = this.digest();
                    console.log("[crypto] digest=" + algorithm + " out=" + toHex(output));
                    return output;
                };
                console.log("[crypto] MessageDigest.digest hooked");
            } catch (err) {
                console.log("[crypto] MessageDigest hook skipped: " + err);
            }
        }
    });
}
