/*
@frida-gui
{"name":"JNI RegisterNatives hook","description":"Trace the JNI table of the current runtime: registration of native methods, class lookups, method lookups, and UTF-8 string conversions.","parameters":[{"name":"hookRegisterNatives","label":"Hook RegisterNatives","type":"boolean","default":true},{"name":"hookFindClass","label":"Hook FindClass","type":"boolean","default":false},{"name":"hookMethodId","label":"Hook GetMethodID","type":"boolean","default":false},{"name":"hookStringUtf","label":"Hook NewStringUTF","type":"boolean","default":false},{"name":"classFilter","label":"Class name contains","placeholder":"com.example","type":"string","default":""},{"name":"maxHits","label":"Maximum hits","type":"number","default":200}]}
*/
const hookRegisterNatives = {{hookRegisterNatives}};
const hookFindClass = {{hookFindClass}};
const hookMethodId = {{hookMethodId}};
const hookStringUtf = {{hookStringUtf}};
const classFilter = {{classFilter}};
const maxHits = {{maxHits}};

// One budget for every hook, so a class that registers on every call cannot turn
// the terminal into a firehose.
let hits = 0;

// Table slots already hooked. Two JNI functions never share a pointer, but
// attaching twice to one is still a real risk when a script is re-run in a live
// process, so the address is the key.
const seen = {};

// Every line leaves through one reporter: the prefix, the `maxHits` budget, and
// the "quiet by configuration" cases are decided in one place instead of at a
// dozen call sites that each have to remember them.
function report(line) {
    console.log("[jni] " + line);
}

function describeAddress(address) {
    try {
        const module = Process.findModuleByAddress(address);
        if (module !== null && module !== undefined) {
            return module.name + "+0x" + address.sub(module.base).toString(16);
        }
    } catch (err) {
        // A pointer outside every module is not an error: report it as-is.
    }
    return address.toString();
}

function classMatches(name) {
    // An empty name means this runtime could not answer, not that the class is
    // named "": filtering on an unknown name would hide every hit.
    if (classFilter === "" || name === "") {
        return true;
    }
    return name.indexOf(classFilter) !== -1;
}

function truncate(text, limit) {
    if (text.length <= limit) {
        return text;
    }
    return text.substring(0, limit) + "...";
}

if (!Java.available) {
    report("the Java runtime is not available in this process");
} else {
    Java.perform(function () {
        try {
            // `handle` is the JNIEnv*: its first pointer-sized field is the
            // JNINativeInterface table, and every entry is one slot in it.
            const env = Java.vm.getEnv();
            const table = env.handle.readPointer();
            const pointerSize = Process.pointerSize;

            function slot(index) {
                return table.add(index * pointerSize).readPointer();
            }

            function hookSlot(index, label, callbacks) {
                const target = slot(index);
                if (target.isNull()) {
                    report(label + " is not provided by this runtime");
                    return false;
                }

                const key = target.toString();
                if (seen[key] === true) {
                    report(label + " is already hooked at " + key);
                    return false;
                }
                seen[key] = true;

                Interceptor.attach(target, callbacks);
                report("hooked " + label + " (table index " + index + ")");
                return true;
            }

            // The env wrapper knows the GetClassName slot for this runtime; no
            // table index is hard-coded here, because a wrong index would call an
            // unrelated JNI function with these arguments and crash the target.
            let classNameAvailable = true;

            function classNameOf(clazz) {
                if (clazz.isNull()) {
                    return "";
                }
                try {
                    const env = Java.vm.getEnv();
                    if (typeof env.getClassName === "function") {
                        const name = env.getClassName(clazz);
                        return name === null || name === undefined ? "" : String(name);
                    }
                } catch (err) {
                    // Fall through to the one-time warning below.
                }
                if (classNameAvailable) {
                    classNameAvailable = false;
                    report("this runtime does not expose JNI class names; the class filter is ignored");
                }
                return "";
            }

            if (hookFindClass) {
                hookSlot(6, "FindClass", {
                    onEnter(args) {
                        if (hits >= maxHits) {
                            return;
                        }
                        const namePtr = args[1];
                        if (namePtr.isNull()) {
                            return;
                        }
                        const name = namePtr.readCString() || "";
                        if (!classMatches(name)) {
                            return;
                        }
                        hits += 1;
                        report("FindClass(" + name + ")");
                    }
                });
            }

            function hookMethodLookup(index, label) {
                hookSlot(index, label, {
                    onEnter(args) {
                        if (hits >= maxHits) {
                            return;
                        }
                        const namePtr = args[2];
                        const signaturePtr = args[3];
                        if (namePtr.isNull()) {
                            return;
                        }
                        const name = namePtr.readCString() || "";
                        const signature = signaturePtr.isNull()
                            ? ""
                            : (signaturePtr.readCString() || "");
                        const className = classNameOf(args[1]);
                        if (!classMatches(className)) {
                            return;
                        }
                        hits += 1;
                        report(label + " " + className + "->" + name + signature);
                    }
                });
            }

            if (hookMethodId) {
                hookMethodLookup(33, "GetMethodID");
                hookMethodLookup(113, "GetStaticMethodID");
            }

            if (hookStringUtf) {
                hookSlot(167, "NewStringUTF", {
                    onEnter(args) {
                        if (hits >= maxHits) {
                            return;
                        }
                        const textPtr = args[1];
                        if (textPtr.isNull()) {
                            return;
                        }
                        hits += 1;
                        report("NewStringUTF(" + truncate(textPtr.readCString() || "", 120) + ")");
                    }
                });

                hookSlot(169, "GetStringUTFChars", {
                    onEnter(args) {
                        if (hits >= maxHits) {
                            return;
                        }
                        hits += 1;
                        report("GetStringUTFChars(" + describeAddress(args[1]) + ")");
                    }
                });
            }

            if (hookRegisterNatives) {
                // RegisterNatives(JNIEnv*, jclass, const JNINativeMethod*, jint).
                // One JNINativeMethod is { const char* name; const char* signature;
                // void* fnPtr; }, so the entries are three pointers apart.
                hookSlot(215, "RegisterNatives", {
                    onEnter(args) {
                        if (hits >= maxHits) {
                            return;
                        }
                        const clazz = args[1];
                        const methods = args[2];
                        const count = args[3].toInt32();
                        if (methods.isNull() || count <= 0) {
                            return;
                        }
                        const className = classNameOf(clazz);
                        if (!classMatches(className)) {
                            return;
                        }

                        for (let index = 0; index < count && hits < maxHits; index += 1) {
                            const entry = methods.add(index * 3 * pointerSize);
                            const namePtr = entry.readPointer();
                            const signaturePtr = entry.add(pointerSize).readPointer();
                            const fnPtr = entry.add(2 * pointerSize).readPointer();
                            if (namePtr.isNull() || fnPtr.isNull()) {
                                continue;
                            }

                            hits += 1;
                            const name = namePtr.readCString() || "";
                            const signature = signaturePtr.isNull()
                                ? ""
                                : (signaturePtr.readCString() || "");
                            let symbol = "";
                            try {
                                symbol = DebugSymbol.fromAddress(fnPtr).toString();
                            } catch (err) {
                                symbol = "";
                            }
                            report(
                                className + "->" + name + signature +
                                " @ " + describeAddress(fnPtr) + " " + symbol
                            );
                        }
                    }
                });
            }

            if (!hookRegisterNatives && !hookFindClass && !hookMethodId && !hookStringUtf) {
                report("every hook is disabled: enable one in the form to see JNI traffic");
            }
        } catch (err) {
            report("setup failed: " + err);
        }
    });
}
