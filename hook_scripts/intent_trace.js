/**
 * app-kai — IPC / component tracer
 *
 * Logs activity launches, broadcasts, services and bound services, including
 * data URIs and a short extras preview.
 */
'use strict';

var TAG = 'IPC';
var MAX_DETAIL = 1024;

function log(msg, level) {
    send({type: 'log', level: level || 'info', tag: TAG, msg: String(msg)});
}

function intentText(intent) {
    if (!intent) {
        return '<null>';
    }
    var parts = [];
    try {
        parts.push('action=' + String(intent.getAction()));
    } catch (e) {}
    try {
        var component = intent.getComponent();
        if (component !== null) {
            parts.push('component=' + component.flattenToShortString());
        }
    } catch (e) {}
    try {
        var data = intent.getDataString();
        if (data !== null) {
            parts.push('data=' + data);
        }
    } catch (e) {}
    try {
        var extras = intent.getExtras();
        if (extras !== null) {
            var text = String(extras.toString());
            parts.push('extras=' + (text.length > MAX_DETAIL ? text.slice(0, MAX_DETAIL) + '...' : text));
        }
    } catch (e) {}
    return parts.join(' ');
}

function hookIntentMethod(className, methodName, label) {
    try {
        var cls = Java.use(className);
        cls[methodName].overloads.forEach(function (overload) {
            overload.implementation = function () {
                var args = Array.prototype.slice.call(arguments);
                try {
                    log(label + ' ' + intentText(args[0]), 'info');
                } catch (e) {}
                return overload.call(this, ...args);
            };
        });
        log('已挂载: ' + label, 'debug');
    } catch (e) {
        log('跳过 ' + label + ': ' + e, 'debug');
    }
}

Java.perform(function () {
    var Activity = 'android.app.Activity';
    hookIntentMethod(Activity, 'startActivity', 'startActivity');
    hookIntentMethod(Activity, 'startActivityForResult', 'startActivityForResult');
    hookIntentMethod(Activity, 'startService', 'startService');
    hookIntentMethod(Activity, 'bindService', 'bindService');
    hookIntentMethod(Activity, 'sendBroadcast', 'sendBroadcast');
    hookIntentMethod(Activity, 'sendOrderedBroadcast', 'sendOrderedBroadcast');

    var Context = 'android.content.ContextWrapper';
    hookIntentMethod(Context, 'startActivity', 'Context.startActivity');
    hookIntentMethod(Context, 'sendBroadcast', 'Context.sendBroadcast');
    hookIntentMethod(Context, 'startService', 'Context.startService');
    hookIntentMethod(Context, 'bindService', 'Context.bindService');
});
