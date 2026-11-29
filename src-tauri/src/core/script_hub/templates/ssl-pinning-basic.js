/*
 * The three pinning checks that cover most Android apps: the Conscrypt trust
 * manager, OkHttp's certificate pinner, and the TrustManager a custom
 * SSLContext is initialised with. Every hook is independent, so a class the app
 * does not ship is a logged skip rather than a dead script.
 */
if (!Java.available) {
    console.log("[ssl] Java runtime is not available");
} else {
    Java.perform(function () {
        console.log("[ssl] installing hooks");

        try {
            const TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");
            TrustManagerImpl.verifyChain.implementation = function (untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData) {
                console.log("[ssl] TrustManagerImpl.verifyChain host=" + host);
                return untrustedChain;
            };
        } catch (err) {
            console.log("[ssl] TrustManagerImpl hook skipped: " + err);
        }

        try {
            const CertificatePinner = Java.use("okhttp3.CertificatePinner");
            CertificatePinner.check.overload("java.lang.String", "java.util.List").implementation = function (host, peerCertificates) {
                console.log("[ssl] OkHttp CertificatePinner.check host=" + host);
                return;
            };
        } catch (err) {
            console.log("[ssl] OkHttp hook skipped: " + err);
        }

        try {
            const X509TrustManager = Java.use("javax.net.ssl.X509TrustManager");
            const SSLContext = Java.use("javax.net.ssl.SSLContext");
            const TrustManager = Java.registerClass({
                name: "dev.frida.gui.helper.TrustManager",
                implements: [X509TrustManager],
                methods: {
                    checkClientTrusted: function (chain, authType) {},
                    checkServerTrusted: function (chain, authType) {},
                    getAcceptedIssuers: function () {
                        return [];
                    }
                }
            });
            SSLContext.init.overload(
                "[Ljavax.net.ssl.KeyManager;",
                "[Ljavax.net.ssl.TrustManager;",
                "java.security.SecureRandom"
            ).implementation = function (keyManagers, trustManagers, secureRandom) {
                console.log("[ssl] SSLContext.init replaced the TrustManager");
                return this.init(keyManagers, [TrustManager.$new()], secureRandom);
            };
        } catch (err) {
            console.log("[ssl] SSLContext hook skipped: " + err);
        }
    });
}
