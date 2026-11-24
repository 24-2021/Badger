/**
 * app-kai — SharedPreferences tracer
 *
 * Logs reads and writes, including the file name used by getSharedPreferences.
 */
'use strict';

var TAG = 'Prefs';
var MAX_VALUE = 512;

function log(msg, level) {
    send({type: 'log', level: level || 'info', tag: TAG, msg: String(msg)});
}

function preview(value) {
    var text = String(value === null || value === undefined ? '<null>' : value);
    if (text.length > MAX_VALUE) {
        text = text.slice(0, MAX_VALUE) + '...';
    }
    return text;
}

function hookMethod(className, methodName, label, format) {
    try {
        var cls = Java.use(className);
        cls[methodName].overloads.forEach(function (overload) {
            overload.implementation = function () {
                var args = Array.prototype.slice.call(arguments);
                var result = overload.call(this, ...args);
                try {
                    log(label + ' ' + format(this, args, result), 'debug');
                } catch (e) {}
                return result;
            };
        });
        log('已挂载: ' + label, 'debug');
    } catch (e) {
        log('跳过 ' + label + ': ' + e, 'debug');
    }
}

Java.perform(function () {
    try {
        var ContextImpl = Java.use('android.app.ContextImpl');
        ContextImpl.getSharedPreferences.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var args = Array.prototype.slice.call(arguments);
                log('打开 SharedPreferences: ' + args[0] + ' mode=' + args[1], 'info');
                return overload.call(this, ...args);
            };
        });
    } catch (e) {
        log('ContextImpl hook 不可用: ' + e, 'debug');
    }

    ['getString', 'getInt', 'getLong', 'getFloat', 'getBoolean', 'getStringSet', 'contains']
        .forEach(function (method) {
            hookMethod('android.app.SharedPreferencesImpl', method, 'Prefs.' + method, function (self, args, result) {
                return 'key=' + args[0] + ' value=' + preview(result);
            });
        });

    ['putString', 'putInt', 'putLong', 'putFloat', 'putBoolean']
        .forEach(function (method) {
            hookMethod('android.app.SharedPreferencesImpl$EditorImpl', method, 'Prefs.' + method, function (self, args) {
                return 'key=' + args[0] + ' value=' + preview(args[1]);
            });
        });

    ['remove', 'clear', 'commit', 'apply'].forEach(function (method) {
        hookMethod('android.app.SharedPreferencesImpl$EditorImpl', method, 'Prefs.' + method, function (self, args, result) {
            return method === 'remove' ? 'key=' + args[0] : 'result=' + result;
        });
    });
});
