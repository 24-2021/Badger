/**
 * Badger — HTTP traffic tracer
 *
 * OkHttp clients built after the script is loaded are captured in full
 * (request/response headers and body).  HttpURLConnection calls are logged
 * with URL, method and status; their bodies are not duplicated because
 * consuming the stream would break the app.
 */
'use strict';

var TAG = 'HTTP';
var MAX_TEXT = 262144;

function log(msg, level) {
    send({type: 'log', level: level || 'info', tag: TAG, msg: String(msg)});
}

function truncate(text, limit) {
    var value = String(text === null || text === undefined ? '' : text);
    var max = limit || MAX_TEXT;
    if (value.length > max) {
        return value.slice(0, max) + '\n...[truncated ' + value.length + ' chars]';
    }
    return value;
}

function bodyToText(body) {
    if (body === null || body === undefined) {
        return '';
    }
    try {
        var Buffer = Java.use('okio.Buffer');
        var buffer = Buffer.$new();
        body.writeTo(buffer);
        var size = Number(buffer.size());
        var text = String(buffer.readUtf8());
        return size > MAX_TEXT ? truncate(text) : text;
    } catch (e) {
        return '<unreadable body: ' + e + '>';
    }
}

function emit(method, url, status, reqHeaders, reqBody, respHeaders, respBody, ms, source) {
    send({
        type: 'http',
        method: method,
        url: url,
        status: status,
        req_headers: truncate(reqHeaders, 16384),
        req_body: truncate(reqBody, 65536),
        resp_headers: truncate(respHeaders, 16384),
        resp_body: truncate(respBody, 131072),
        ms: ms,
        source: source
    });
    log(method + ' ' + url + ' -> ' + status + ' (' + ms + ' ms)', 'info');
}

Java.perform(function () {
    // ── OkHttp: install a logging interceptor on every newly built client ──
    try {
        var Interceptor = Java.use('okhttp3.Interceptor');
        var HttpLogger = Java.registerClass({
            name: 'badger.HttpLogger',
            implements: [Interceptor],
            methods: {
                intercept: function (chain) {
                    var request = chain.request();
                    var method = String(request.method());
                    var url = String(request.url().toString());
                    var reqHeaders = String(request.headers().toString());
                    var reqBody = '';
                    try {
                        reqBody = bodyToText(request.body());
                    } catch (e) {}
                    var started = Date.now();
                    var response = chain.proceed(request);
                    var status = Number(response.code());
                    var respHeaders = String(response.headers().toString());
                    var respBody = '';
                    try {
                        var peek = response.peekBody(MAX_TEXT);
                        respBody = String(peek.string());
                    } catch (e) {
                        respBody = '<peek failed: ' + e + '>';
                    }
                    emit(method, url, status, reqHeaders, reqBody, respHeaders, respBody,
                         Date.now() - started, 'okhttp');
                    return response;
                }
            }
        });

        var Builder = Java.use('okhttp3.OkHttpClient$Builder');
        var build = Builder.build.overload();
        build.implementation = function () {
            try {
                this.addInterceptor(HttpLogger.$new());
            } catch (e) {
                log('安装 OkHttp 拦截器失败: ' + e, 'warning');
            }
            return build.call(this);
        };
        log('已挂载: OkHttpClient.Builder.build', 'debug');
    } catch (e) {
        log('OkHttp hook 不可用: ' + e, 'debug');
    }

    // ── HttpURLConnection: URL / method / status ─────────────────────────
    try {
        var URL = Java.use('java.net.URL');
        URL.openConnection.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var url = String(this.toString());
                var conn = overload.call(this, ...arguments);
                try {
                    if (conn && conn.getRequestMethod) {
                        log('URL.openConnection ' + conn.getRequestMethod() + ' ' + url, 'debug');
                    } else {
                        log('URL.openConnection ' + url, 'debug');
                    }
                } catch (e) {}
                return conn;
            };
        });
    } catch (e) {
        log('URL.openConnection hook 失败: ' + e, 'debug');
    }

    function hookResponse(className) {
        try {
            var cls = Java.use(className);
            ['getInputStream', 'getErrorStream'].forEach(function (methodName) {
                var method = cls[methodName];
                if (!method || !method.overloads) {
                    return;
                }
                method.overloads.forEach(function (overload) {
                    overload.implementation = function () {
                        var stream = overload.call(this, ...arguments);
                        try {
                            var url = String(this.getURL().toString());
                            var method = String(this.getRequestMethod());
                            var status = Number(this.getResponseCode());
                            var reqHeaders = '';
                            var respHeaders = '';
                            try {
                                reqHeaders = String(this.getRequestProperties());
                            } catch (e) {}
                            try {
                                respHeaders = String(this.getHeaderFields());
                            } catch (e) {}
                            emit(method, url, status, reqHeaders, '', respHeaders, '', 0, 'urlconnection');
                        } catch (e) {}
                        return stream;
                    };
                });
                log('已挂载: ' + className + '.' + methodName, 'debug');
            });
        } catch (e) {
            log('跳过 ' + className + '.getInputStream: ' + e, 'debug');
        }
    }

    hookResponse('com.android.okhttp.internal.huc.HttpURLConnectionImpl');
    hookResponse('com.android.okhttp.internal.huc.HttpsURLConnectionImpl');
});
