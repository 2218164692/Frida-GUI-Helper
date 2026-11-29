/*
 * Log every Intent that leaves an Activity or a ContextWrapper: action, data,
 * component, and extras. This is the fastest way to tell which screen started
 * which deep link or internal activity.
 */
if (!Java.available) {
    console.log("[intent] Java runtime is not available");
} else {
    Java.perform(function () {
        function dumpIntent(prefix, intent) {
            try {
                console.log(prefix + " action=" + intent.getAction());
                console.log(prefix + " data=" + intent.getDataString());
                console.log(prefix + " component=" + intent.getComponent());
                console.log(prefix + " extras=" + intent.getExtras());
            } catch (err) {
                console.log(prefix + " dump failed: " + err);
            }
        }

        try {
            const Activity = Java.use("android.app.Activity");
            Activity.startActivity.overload("android.content.Intent").implementation = function (intent) {
                dumpIntent("[intent] Activity.startActivity", intent);
                return this.startActivity(intent);
            };
        } catch (err) {
            console.log("[intent] Activity hook skipped: " + err);
        }

        try {
            const ContextWrapper = Java.use("android.content.ContextWrapper");
            ContextWrapper.startActivity.overload("android.content.Intent").implementation = function (intent) {
                dumpIntent("[intent] ContextWrapper.startActivity", intent);
                return this.startActivity(intent);
            };
        } catch (err) {
            console.log("[intent] ContextWrapper hook skipped: " + err);
        }
    });
}
