/*
@frida-gui
{"name":"Java method hook","description":"Hook every overload of one Java method, log its arguments, and either call through to the original or swallow the call.","parameters":[{"name":"className","label":"Class","placeholder":"android.app.Activity","type":"string","required":true,"default":"android.app.Activity"},{"name":"methodName","label":"Method","placeholder":"onCreate","type":"string","required":true,"default":"onCreate"},{"name":"logArguments","label":"Log arguments","type":"boolean","default":true},{"name":"callOriginal","label":"Call original","type":"boolean","default":true}]}
*/
if (!Java.available) {
    console.log("[java-hook] Java runtime is not available");
} else {
    Java.perform(function () {
        const className = {{className}};
        const methodName = {{methodName}};
        const logArguments = {{logArguments}};
        const callOriginal = {{callOriginal}};

        try {
            const Target = Java.use(className);
            const overloads = Target[methodName].overloads;
            console.log("[java-hook] " + className + "." + methodName + " has " + overloads.length + " overload(s)");

            overloads.forEach(function (overload) {
                overload.implementation = function () {
                    if (logArguments) {
                        const rendered = [];
                        for (let index = 0; index < arguments.length; index += 1) {
                            rendered.push(String(arguments[index]));
                        }
                        console.log("[java-hook] " + methodName + "(" + rendered.join(", ") + ")");
                    }

                    if (!callOriginal) {
                        return undefined;
                    }
                    return overload.apply(this, arguments);
                };
            });

            console.log("[java-hook] hooked " + className + "." + methodName);
        } catch (err) {
            console.log("[java-hook] hook failed: " + err);
        }
    });
}
