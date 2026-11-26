/**
 * Badger — WebView debugging switch + activity log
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
            Java.scheduleOnMainThread(function () {
                try {
                    WebView.setWebContentsDebuggingEnabled(true);
                    log('已开启 WebView.setWebContentsDebuggingEnabled(true)', 'info');
                } catch (e) {
                    log('开启 WebView 调试失败（等待应用调用）: ' + e, 'debug');
                }
            });
        } catch (e) {
            log('无法调度 WebView 调试开关: ' + e, 'debug');
        }
        try {
            WebView.setWebContentsDebuggingEnabled.overloads.forEach(function (overload) {
                overload.implementation = function (enabled) {
                    log('拦截 setWebContentsDebuggingEnabled(' + enabled + ') -> true', 'info');
                    return overload.call(this, true);
                };
            });
        } catch (e) {}

        WebView.loadUrl.overloads.forEach(function (overload) {
            overload.implementation = function () {
                try {
                    log('loadUrl: ' + arguments[0], 'info');
                } catch (e) {}
                return overload.call(this, ...arguments);
            };
        });

        ['loadData', 'loadDataWithBaseURL', 'postUrl'].forEach(function (methodName) {
            try {
                var method = WebView[methodName];
                if (!method || !method.overloads) {
                    return;
                }
                method.overloads.forEach(function (overload) {
                    overload.implementation = function () {
                        try {
                            if (methodName === 'loadDataWithBaseURL') {
                                log('loadDataWithBaseURL base=' + arguments[0] +
                                    ' data=' + String(arguments[1]).slice(0, 256), 'info');
                            } else if (methodName === 'postUrl') {
                                log('postUrl: ' + arguments[0], 'info');
                            } else {
                                log('loadData mime=' + arguments[1] +
                                    ' data=' + String(arguments[0]).slice(0, 256), 'info');
                            }
                        } catch (e) {}
                        return overload.call(this, ...arguments);
                    };
                });
                log('已挂载: WebView.' + methodName, 'debug');
            } catch (e) {
                log('跳过 WebView.' + methodName + ': ' + e, 'debug');
            }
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
