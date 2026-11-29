/*
 * Create a Java class at run time, which is how a template fakes an interface the
 * app already expects: a Runnable, a callback, or a permissive TrustManager.
 */
if (!Java.available) {
    console.log("[registerClass] Java runtime is not available");
} else {
    Java.perform(function () {
        try {
            const Runnable = Java.use("java.lang.Runnable");
            const DynamicRunnable = Java.registerClass({
                name: "dev.frida.gui.DynamicRunnable",
                implements: [Runnable],
                fields: {
                    tag: "java.lang.String"
                },
                methods: {
                    $init: [{
                        returnType: "void",
                        argumentTypes: ["java.lang.String"],
                        implementation: function (tag) {
                            this.tag.value = tag;
                        }
                    }],
                    run: function () {
                        console.log("[registerClass] run tag=" + this.tag.value);
                    }
                }
            });

            const instance = DynamicRunnable.$new("created-at-runtime");
            instance.run();
            console.log("[registerClass] created " + instance.$className);
        } catch (err) {
            console.log("[registerClass] failed: " + err);
        }
    });
}
