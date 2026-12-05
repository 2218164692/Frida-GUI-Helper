/*
@frida-gui
{"name":"iOS ObjC method & dyld hook","description":"Hook one Objective-C selector, and optionally watch what dyld loads, on a runtime that may or may not expose the ObjC bridge.","parameters":[{"name":"className","label":"Class","type":"string","default":"NSURLSession"},{"name":"selectorName","label":"Selector","type":"string","default":"dataTaskWithRequest:completionHandler:"},{"name":"hookDyld","label":"Hook dyld","type":"boolean","default":false},{"name":"printBacktrace","label":"Print backtrace","type":"boolean","default":false},{"name":"maxHits","label":"Max hits","type":"number","default":100}]}
*/
/*
 * Hook one Objective-C selector on iOS, on both Frida generations.
 *
 * Frida 16 exposes an `ObjC` bridge as a global inside the script realm; Frida
 * 17 removed that global. Rather than shipping two templates, the IMP pointer is
 * resolved through the bridge when it exists and through the Objective-C C
 * runtime exports (`objc_getClass`, `sel_registerName`, `class_getInstanceMethod`,
 * `class_getClassMethod`, `method_getImplementation`) when it does not. Both
 * paths end at `Interceptor.attach`, so the callback, the budget, and the
 * backtrace are written once.
 *
 * `maxHits` caps how many lines the script prints: a hook on a hot selector can
 * produce one line per network request, and an unbounded terminal is a session
 * that looks hung. `maxHits <= 0` prints every hit.
 */
const className = {{className}};
const selectorName = {{selectorName}};
const hookDyld = {{hookDyld}};
const printBacktrace = {{printBacktrace}};
const maxHits = {{maxHits}};

const bridgeAvailable = typeof ObjC !== "undefined" && ObjC !== null && ObjC.available === true;
let reported = 0;

function report(message, context) {
    if (maxHits > 0 && reported >= maxHits) {
        return;
    }
    reported += 1;

    let line = "[objc] " + message;
    if (printBacktrace && context !== null && context !== undefined) {
        try {
            line += "\n" + Thread.backtrace(context, Backtracer.ACCURATE)
                .map(function (address) {
                    return "    " + DebugSymbol.fromAddress(address);
                })
                .join("\n");
        } catch (err) {
            line += "\n    <backtrace unavailable: " + err + ">";
        }
    }
    console.log(line);
}

function readImagePath(pointer) {
    try {
        if (pointer === null || pointer.isNull()) {
            return null;
        }
        return pointer.readCString();
    } catch (err) {
        return null;
    }
}

function resolveFromBridge() {
    const klass = ObjC.classes[className];
    if (!klass) {
        throw new Error("class not found: " + className);
    }
    const method = klass[selectorName];
    if (!method) {
        throw new Error("method not found: " + className + " " + selectorName);
    }
    const implementation = method.implementation;
    if (!implementation) {
        throw new Error("method has no implementation: " + className + " " + selectorName);
    }
    return implementation;
}

function resolveFromRuntime() {
    const names = [
        "objc_getClass",
        "sel_registerName",
        "class_getInstanceMethod",
        "class_getClassMethod",
        "method_getImplementation"
    ];

    const missing = [];
    const addresses = {};
    names.forEach(function (name) {
        const address = Module.findGlobalExportByName(name);
        if (address === null) {
            missing.push(name);
        } else {
            addresses[name] = address;
        }
    });
    if (missing.length > 0) {
        throw new Error("the ObjC runtime does not export " + missing.join(", "));
    }

    const objcGetClass = new NativeFunction(addresses.objc_getClass, "pointer", ["pointer"]);
    const selRegisterName = new NativeFunction(addresses.sel_registerName, "pointer", ["pointer"]);
    const getInstanceMethod = new NativeFunction(addresses.class_getInstanceMethod, "pointer", ["pointer", "pointer"]);
    const getClassMethod = new NativeFunction(addresses.class_getClassMethod, "pointer", ["pointer", "pointer"]);
    const getImplementation = new NativeFunction(addresses.method_getImplementation, "pointer", ["pointer"]);

    const klass = objcGetClass(Memory.allocUtf8String(className));
    if (klass.isNull()) {
        throw new Error("class not found: " + className);
    }

    const selector = selRegisterName(Memory.allocUtf8String(selectorName));
    if (selector.isNull()) {
        throw new Error("selector is invalid: " + selectorName);
    }

    let method = getInstanceMethod(klass, selector);
    if (method.isNull()) {
        method = getClassMethod(klass, selector);
    }
    if (method.isNull()) {
        throw new Error("method not found: " + className + " " + selectorName);
    }

    const implementation = getImplementation(method);
    if (implementation === null || implementation.isNull()) {
        throw new Error("method has no implementation: " + className + " " + selectorName);
    }
    return implementation;
}

let implementation = null;
try {
    implementation = bridgeAvailable ? resolveFromBridge() : resolveFromRuntime();
} catch (err) {
    report("cannot resolve " + className + " " + selectorName + ": " + err);
}

if (implementation !== null) {
    try {
        Interceptor.attach(implementation, {
            onEnter: function (args) {
                report("call " + className + " " + selectorName + " self=" + args[0], this.context);
            }
        });
        report(
            "hooked " + className + " " + selectorName + " at " + implementation
            + " via " + (bridgeAvailable ? "the ObjC bridge" : "the native ObjC runtime")
        );
    } catch (err) {
        report("hook failed: " + err);
    }
}

if (hookDyld) {
    const dlopen = Module.findGlobalExportByName("dlopen");
    if (dlopen === null) {
        report("dlopen is not exported by this process");
    } else {
        try {
            Interceptor.attach(dlopen, {
                onEnter: function (args) {
                    this.image = readImagePath(args[0]);
                },
                onLeave: function (retval) {
                    if (retval.isNull()) {
                        return;
                    }
                    report("dlopen " + (this.image === null ? "<unknown>" : this.image), this.context);
                }
            });
            report("watching dlopen");
        } catch (err) {
            report("dlopen hook failed: " + err);
        }
    }

    const registerAddImage = Module.findGlobalExportByName("_dyld_register_func_for_add_image");
    if (registerAddImage === null) {
        report("_dyld_register_func_for_add_image is not exported by this process");
    } else {
        try {
            Interceptor.attach(registerAddImage, {
                onEnter: function (args) {
                    report("_dyld_register_func_for_add_image(" + args[0] + ")", this.context);
                }
            });
            report("watching _dyld_register_func_for_add_image");
        } catch (err) {
            report("_dyld_register_func_for_add_image hook failed: " + err);
        }
    }
}
