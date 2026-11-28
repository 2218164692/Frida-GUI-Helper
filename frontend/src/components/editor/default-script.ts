/** Default document for the M0 workbench; the script hub replaces it in M3. */
export const DEFAULT_SCRIPT = `// Frida 17 · hook a Java method on the attached target.
Java.perform(function () {
  const Activity = Java.use("android.app.Activity");

  Activity.onResume.implementation = function () {
    console.log("[frida-gui] onResume", this.getClass().getName());
    return this.onResume();
  };
});

console.log("[frida-gui] hook installed");
`;
