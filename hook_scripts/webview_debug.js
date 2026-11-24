/**
 * app-kai — WebView debugging switch + activity log
 *
 * Enables WebView remote debugging and logs URL / JS bridge usage.
 * Open chrome://inspect/#devices on the host after loading this script.
 */
'use strict';

var TAG = 'WebView';

function log(msg, level) {
    send({type: 'log', level: level || 'info', tag: TAG, msg: String(msg)});
}

Java.perform(function () {
    try {
        var WebView = Java.use('android.webkit.WebView');
        try {
            WebView.setWebContentsDebuggingEnabled(true);
            log('已直接开启 WebView.setWebContentsDebuggingEnabled(true)', 'info');
        } catch (e) {
            log('直接开启失败（等待应用调用）: ' + e, 'debug');
        }
        try {
            WebView.setWebContentsDebuggingEnabled.implementation = function (enabled) {
                log('拦截 setWebContentsDebuggingEnabled(' + enabled + ') -> true', 'info');
                return this.setWebContentsDebuggingEnabled(true);
            };
        } catch (e) {}

        WebView.loadUrl.overloads.forEach(function (overload) {
            overload.implementation = function () {
                try {
                    log('loadUrl: ' + arguments[0], 'info');
                } catch (e) {}
                return overload.call(this, ...arguments);
            };
        });

        WebView.evaluateJavascript.overloads.forEach(function (overload) {
            overload.implementation = function () {
                try {
                    log('evaluateJavascript: ' + String(arguments[0]).slice(0, 512), 'debug');
                } catch (e) {}
                return overload.call(this, ...arguments);
            };
        });

        WebView.addJavascriptInterface.implementation = function (object, name) {
            try {
                var className = '<unknown>';
                if (object !== null) {
                    className = String(object.getClass().getName());
                }
                log('addJavascriptInterface name=' + name + ' class=' + className, 'warning');
            } catch (e) {}
            return this.addJavascriptInterface(object, name);
        };
    } catch (e) {
        log('WebView hook 失败: ' + e, 'error');
    }
});
