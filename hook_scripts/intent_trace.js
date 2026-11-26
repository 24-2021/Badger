/**
 * Badger — IPC / component tracer
 *
 * Logs activity launches, broadcasts, services and bound services, including
 * data URIs and a short extras preview.
 */
'use strict';

var TAG = 'IPC';
var MAX_DETAIL = 1024;
var MAX_EXTRAS = 16;

function log(msg, level) {
    send({type: 'log', level: level || 'info', tag: TAG, msg: String(msg)});
}

function clip(text, limit) {
    var value = String(text === null || text === undefined ? '' : text);
    if (value.length > limit) {
        return value.slice(0, limit) + '...';
    }
    return value;
}

function valueText(value) {
    if (value === null || value === undefined) {
        return '<null>';
    }
    try {
        return String(value);
    } catch (e) {
        return '<object>';
    }
}

function extrasText(intent) {
    try {
        var extras = intent.getExtras();
        if (extras === null) {
            return '';
        }
        var keys = extras.keySet().toArray();
        var parts = [];
        var limit = Math.min(keys.length, MAX_EXTRAS);
        for (var i = 0; i < limit; i++) {
            var key = String(keys[i]);
            var value = '<unreadable>';
            try {
                value = valueText(extras.get(key));
            } catch (e) {}
            parts.push(key + '=' + clip(value, 96));
        }
        if (keys.length > limit) {
            parts.push('...(' + keys.length + ' keys)');
        }
        return parts.join(', ');
    } catch (e) {
        return '';
    }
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
            parts.push('data=' + clip(data, 512));
        }
    } catch (e) {}
    try {
        var pkg = intent.getPackage();
        if (pkg !== null) {
            parts.push('package=' + pkg);
        }
    } catch (e) {}
    try {
        parts.push('flags=0x' + Number(intent.getFlags()).toString(16));
    } catch (e) {}
    try {
        var categories = intent.getCategories();
        if (categories !== null && !categories.isEmpty()) {
            parts.push('categories=' + clip(categories.toString(), 256));
        }
    } catch (e) {}
    try {
        var extras = extrasText(intent);
        if (extras) {
            parts.push('extras={' + clip(extras, MAX_DETAIL) + '}');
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
    hookIntentMethod(Activity, 'startActivityIfNeeded', 'startActivityIfNeeded');
    hookIntentMethod(Activity, 'startNextMatchingActivity', 'startNextMatchingActivity');
    hookIntentMethod(Activity, 'startService', 'startService');
    hookIntentMethod(Activity, 'startForegroundService', 'Activity.startForegroundService');
    hookIntentMethod(Activity, 'bindService', 'bindService');
    hookIntentMethod(Activity, 'sendBroadcast', 'sendBroadcast');
    hookIntentMethod(Activity, 'sendOrderedBroadcast', 'Activity.sendOrderedBroadcast');

    var Context = 'android.content.ContextWrapper';
    hookIntentMethod(Context, 'startActivity', 'Context.startActivity');
    hookIntentMethod(Context, 'startActivityForResult', 'Context.startActivityForResult');
    hookIntentMethod(Context, 'startService', 'Context.startService');
    hookIntentMethod(Context, 'startForegroundService', 'Context.startForegroundService');
    hookIntentMethod(Context, 'bindService', 'Context.bindService');
    hookIntentMethod(Context, 'sendBroadcast', 'Context.sendBroadcast');
    hookIntentMethod(Context, 'sendOrderedBroadcast', 'Context.sendOrderedBroadcast');
});
