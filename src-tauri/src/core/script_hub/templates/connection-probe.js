/*
 * The smallest useful script: it hooks nothing and patches nothing, it only
 * proves that the injection path works and that the runtime answers.
 */
console.log("[probe] script loaded");
console.log("[probe] frida=" + Frida.version + " runtime=" + Script.runtime);
console.log("[probe] pid=" + Process.id + " arch=" + Process.arch + " pointerSize=" + Process.pointerSize);
console.log("[probe] platform=" + Process.platform + " pageSize=" + Process.pageSize);
console.log("[probe] java.available=" + Java.available);
setTimeout(function () {
    console.log("[probe] alive after 1000ms");
}, 1000);
