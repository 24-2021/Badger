/**
 * Badger — SharedPreferences tracer
 *
 * Logs SharedPreferences writes immediately and reads after startup.
 */
'use strict';

var TAG = 'Prefs';
var MAX_VALUE = 512;
// 读取钩子会替换 SharedPreferencesImpl 的热点方法。部分加固应用（实测
// 高德 Android 15）在进程启动 3~6 秒内挂载读取钩子会触发原生 SIGSEGV；
// 延后到启动完成后挂载可避开该竞态，代价是丢失最早的读取记录。
var TRACE_READS = true;
var READ_HOOK_DELAY_MS = 6000;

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
                    var detail = format ? format(this, args, result) : '';
                    log(label + (detail ? ' ' + detail : ''), 'debug');
                } catch (e) {}
                return result;
            };
        });
        log('已挂载: ' + label, 'debug');
    } catch (e) {
        log('跳过 ' + label + ': ' + e, 'debug');
    }
}

function installReadHooks() {
    ['getString', 'getInt', 'getLong', 'getFloat', 'getBoolean', 'getStringSet', 'contains']
        .forEach(function (method) {
            hookMethod('android.app.SharedPreferencesImpl', method, 'Prefs.' + method, function (self, args, result) {
                return 'key=' + args[0] + ' value=' + preview(result);
            });
        });
    hookMethod('android.app.SharedPreferencesImpl', 'getAll', 'Prefs.getAll', function (self, args, result) {
        return 'value=' + preview(result);
    });
}

Java.perform(function () {
    ['putString', 'putInt', 'putLong', 'putFloat', 'putBoolean', 'putStringSet']
        .forEach(function (method) {
            hookMethod('android.app.SharedPreferencesImpl$EditorImpl', method, 'Prefs.' + method, function (self, args) {
                return 'key=' + args[0] + ' value=' + preview(args[1]);
            });
        });

    ['remove', 'clear', 'commit', 'apply']
        .forEach(function (method) {
            hookMethod('android.app.SharedPreferencesImpl$EditorImpl', method, 'Prefs.' + method);
        });

    if (!TRACE_READS) {
        log('SharedPreferences 读取追踪已关闭', 'debug');
        return;
    }
    log('SharedPreferences 读取追踪将在 ' + READ_HOOK_DELAY_MS + 'ms 后挂载', 'debug');
    setTimeout(function () {
        Java.perform(function () {
            installReadHooks();
            log('SharedPreferences 读取追踪已挂载', 'debug');
        });
    }, READ_HOOK_DELAY_MS);
});
