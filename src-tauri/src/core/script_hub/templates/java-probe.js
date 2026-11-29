/*
 * Enter Java.perform and read the current application's package name, so a
 * failure here separates "ART is not instrumentable" from "the target is wrong".
 */
console.log("[java-probe] script loaded");
if (!Java.available) {
    console.log("[java-probe] Java runtime is not available");
} else {
    Java.perform(function () {
        try {
            const ActivityThread = Java.use("android.app.ActivityThread");
            const app = ActivityThread.currentApplication();
            const packageName = app ? String(app.getPackageName()) : "<no currentApplication>";
            console.log("[java-probe] package=" + packageName);
            console.log("[java-probe] process=" + ActivityThread.currentProcessName());
            console.log("[java-probe] android=" + Java.androidVersion);
        } catch (err) {
            console.log("[java-probe] failed: " + err);
        }
    });
}
