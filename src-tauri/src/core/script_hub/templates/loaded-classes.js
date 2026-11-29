/*
@frida-gui
{"name":"Loaded class enumeration","description":"Print the classes the Java runtime has loaded, optionally filtered by a name fragment.","parameters":[{"name":"keyword","label":"Class name contains","placeholder":"leave empty to print every class","type":"string","default":""}]}
*/
if (!Java.available) {
    console.log("[class] Java runtime is not available");
} else {
    Java.perform(function () {
        const keyword = {{keyword}};
        let printed = 0;

        Java.enumerateLoadedClasses({
            onMatch: function (className) {
                if (!keyword || className.indexOf(keyword) !== -1) {
                    printed += 1;
                    console.log("[class] " + className);
                }
            },
            onComplete: function () {
                console.log("[class] enumeration complete, " + printed + " class(es) reported");
            }
        });
    });
}
