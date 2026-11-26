/**
 * Badger — universal TLS / certificate pinning bypass
 *
 * Covers the common Java trust managers used by OkHttp, HttpURLConnection,
 * Volley, Retrofit and WebView, plus the native OpenSSL/BoringSSL verify
 * hooks.  Server-side pinning and custom Dart/Flutter verifiers are not
 * covered by this script.
 */
'use strict';

var TAG = 'SSL';

function log(msg, level) {
    send({type: 'log', level: level || 'info', tag: TAG, msg: String(msg)});
}

function guarded(label, fn) {
    try {
        fn();
        log('已挂载: ' + label, 'debug');
    } catch (e) {
        log('跳过 ' + label + ': ' + e, 'debug');
    }
}

Java.perform(function () {
    var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    var TrustAll = Java.registerClass({
        name: 'badger.TrustAllManager',
        implements: [X509TrustManager],
        methods: {
            checkClientTrusted: function (chain, authType) {},
            checkServerTrusted: function (chain, authType) {},
            getAcceptedIssuers: function () {
                return Java.array('java.security.cert.X509Certificate', []);
            }
        }
    });

    guarded('SSLContext.init(KeyManager[], TrustManager[], SecureRandom)', function () {
        var init = SSLContext.init.overload(
            '[Ljavax.net.ssl.KeyManager;',
            '[Ljavax.net.ssl.TrustManager;',
            'java.security.SecureRandom'
        );
        init.implementation = function (keyManagers, trustManagers, secureRandom) {
            log('SSLContext.init -> 安装 TrustAll', 'info');
            return init.call(this, keyManagers, [TrustAll.$new()], secureRandom);
        };
    });

    guarded('TrustManagerImpl.verifyChain', function () {
        var TMI = Java.use('com.android.org.conscrypt.TrustManagerImpl');
        TMI.verifyChain.implementation = function (untrustedChain) {
            log('TrustManagerImpl.verifyChain -> 直接返回证书链', 'debug');
            return untrustedChain;
        };
        try {
            TMI.checkTrustedRecursive.implementation = function () {
                return Java.use('java.util.ArrayList').$new();
            };
        } catch (e) {
            log('checkTrustedRecursive 不存在: ' + e, 'debug');
        }
    });

    guarded('HostnameVerifier', function () {
        var HostnameVerifier = Java.use('javax.net.ssl.HostnameVerifier');
        var HttpsURLConnection = Java.use('javax.net.ssl.HttpsURLConnection');
        var AcceptAll = Java.registerClass({
            name: 'badger.AcceptAllHostnameVerifier',
            implements: [HostnameVerifier],
            methods: {
                verify: function (hostname, session) {
                    log('HostnameVerifier.verify(' + hostname + ') -> true', 'debug');
                    return true;
                }
            }
        });
        var setDefault = HttpsURLConnection.setDefaultHostnameVerifier;
        setDefault.implementation = function () {
            return setDefault.call(HttpsURLConnection, AcceptAll.$new());
        };
        var setInstance = HttpsURLConnection.setHostnameVerifier;
        setInstance.implementation = function () {
            return setInstance.call(this, AcceptAll.$new());
        };
    });

    guarded('OkHttp CertificatePinner', function () {
        var Pinner = Java.use('okhttp3.CertificatePinner');
        Pinner.check.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var args = Array.prototype.slice.call(arguments);
                log('CertificatePinner.check(' + (args[0] || '') + ') -> 跳过', 'info');
            };
        });
        try {
            Pinner['check$okhttp'].overloads.forEach(function (overload) {
                overload.implementation = function () {};
            });
        } catch (e) {
            log('check$okhttp 不存在（旧版 OkHttp）', 'debug');
        }
    });

    guarded('OkHostnameVerifier', function () {
        var OkVerifier = Java.use('okhttp3.internal.tls.OkHostnameVerifier');
        OkVerifier.verify.overloads.forEach(function (overload) {
            overload.implementation = function () {
                return true;
            };
        });
    });

    guarded('WebViewClient.onReceivedSslError', function () {
        var WebViewClient = Java.use('android.webkit.WebViewClient');
        WebViewClient.onReceivedSslError.overloads.forEach(function (overload) {
            overload.implementation = function (view, handler, error) {
                var detail = '';
                try {
                    detail = String(error);
                } catch (e) {}
                log('WebView SSL 错误 -> proceed' + (detail ? ': ' + detail : ''), 'warning');
                try {
                    handler.proceed();
                } catch (e) {
                    log('WebView SSL proceed 失败: ' + e, 'warning');
                }
            };
        });
    });
});

// Native OpenSSL / BoringSSL verification, used by Flutter, Cronet and
// apps that link their own libssl.
(function () {
    var getResult = Module.findExportByName(null, 'SSL_get_verify_result');
    if (getResult) {
        Interceptor.attach(getResult, {
            onLeave: function (retval) {
                retval.replace(0);
            }
        });
        log('已挂载: SSL_get_verify_result', 'debug');
    }
    var verifyCert = Module.findExportByName(null, 'X509_verify_cert');
    if (verifyCert) {
        Interceptor.attach(verifyCert, {
            onLeave: function (retval) {
                retval.replace(1);
            }
        });
        log('已挂载: X509_verify_cert', 'debug');
    }
    var setVerify = Module.findExportByName(null, 'SSL_CTX_set_verify');
    if (setVerify) {
        Interceptor.attach(setVerify, {
            onEnter: function (args) {
                args[1] = ptr(0);
            }
        });
        log('已挂载: SSL_CTX_set_verify', 'debug');
    }
})();
