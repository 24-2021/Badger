/**
 * Badger — Java file / content resolver tracer
 *
 * Complements native_io.js: logs Java-level file streams and content://
 * accesses that app code uses directly. Only paths that look like app data
 * or credential stores are emitted; file contents are never read.
 */
'use strict';

var TAG = '文件';
var MAX_EVENTS = 2000;
var MAX_VALUE = 512;
var events = 0;
var limited = false;
var SYSTEM_RE = /^\/(system|apex|vendor|product|odm|system_ext)\//;
var APP_DATA_RE = /\/(shared_prefs|databases|files|cache|no_backup|code_cache|app_webview|app_flutter)\//i;
var SENSITIVE_RE = /(token|secret|credential|cookie|keystore|\.db($|-)|\.xml$|\.json$|\.properties$)/i;

function log(msg, level) {
    if (events >= MAX_EVENTS) {
        if (!limited) {
            limited = true;
            send({type: 'log', level: 'warning', tag: TAG, msg: '事件数量达到上限，后续事件已停止记录'});
        }
        return;
    }
    events++;
    send({type: 'log', level: level || 'info', tag: TAG, msg: String(msg)});
}

function clip(value, limit) {
    var text = String(value === null || value === undefined ? '' : value);
    if (text.length > (limit || MAX_VALUE)) {
        return text.slice(0, limit || MAX_VALUE) + '...';
    }
    return text;
}

function pathOf(value) {
    if (value === null || value === undefined) {
        return '';
    }
    try {
        if (value.getAbsolutePath) {
            return String(value.getAbsolutePath());
        }
    } catch (e) {}
    try {
        return String(value);
    } catch (e) {
        return '';
    }
}

function uriOf(value) {
    if (value === null || value === undefined) {
        return '';
    }
    try {
        return String(value.toString());
    } catch (e) {
        return '';
    }
}

function relevant(path) {
    if (!path) {
        return false;
    }
    if (/^content:\/\//i.test(path)) {
        return true;
    }
    if (SYSTEM_RE.test(path)) {
        return false;
    }
    return APP_DATA_RE.test(path) || SENSITIVE_RE.test(path);
}

function hookConstructor(className, label, argIndex) {
    try {
        var cls = Java.use(className);
        var ctor = cls.$init;
        if (!ctor || !ctor.overloads) {
            return;
        }
        ctor.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var path = '';
                try {
                    path = pathOf(arguments[argIndex]);
                } catch (e) {}
                var result = overload.apply(this, arguments);
                if (relevant(path)) {
                    log(label + ' ' + clip(path), 'debug');
                }
                return result;
            };
        });
        log('已挂载: ' + label, 'debug');
    } catch (e) {
        log('跳过 ' + label + ': ' + e, 'debug');
    }
}

function hookUriMethod(className, methodName, label) {
    try {
        var cls = Java.use(className);
        cls[methodName].overloads.forEach(function (overload) {
            overload.implementation = function () {
                var uri = '';
                try {
                    uri = uriOf(arguments[0]);
                } catch (e) {}
                var result = overload.apply(this, arguments);
                if (relevant(uri)) {
                    log(label + ' ' + clip(uri), 'info');
                }
                return result;
            };
        });
        log('已挂载: ' + label, 'debug');
    } catch (e) {
        log('跳过 ' + label + ': ' + e, 'debug');
    }
}

function hookSqliteOpen(className, methodName, label) {
    try {
        var cls = Java.use(className);
        cls[methodName].overloads.forEach(function (overload) {
            overload.implementation = function () {
                var path = '';
                try {
                    path = pathOf(arguments[0]);
                } catch (e) {}
                var result = overload.apply(this, arguments);
                if (relevant(path)) {
                    log(label + ' ' + clip(path), 'info');
                }
                return result;
            };
        });
        log('已挂载: ' + label, 'debug');
    } catch (e) {
        log('跳过 ' + label + ': ' + e, 'debug');
    }
}

Java.perform(function () {
    hookConstructor('java.io.FileInputStream', 'FileInputStream', 0);
    hookConstructor('java.io.FileOutputStream', 'FileOutputStream', 0);
    hookConstructor('java.io.RandomAccessFile', 'RandomAccessFile', 0);

    var Resolver = 'android.content.ContentResolver';
    hookUriMethod(Resolver, 'openInputStream', 'ContentResolver.openInputStream');
    hookUriMethod(Resolver, 'openOutputStream', 'ContentResolver.openOutputStream');
    hookUriMethod(Resolver, 'openFileDescriptor', 'ContentResolver.openFileDescriptor');

    var DB = 'android.database.sqlite.SQLiteDatabase';
    hookSqliteOpen(DB, 'openDatabase', 'SQLiteDatabase.openDatabase');
    hookSqliteOpen(DB, 'openOrCreateDatabase', 'SQLiteDatabase.openOrCreateDatabase');

    log('Java 文件访问追踪已加载 · 事件上限 ' + MAX_EVENTS, 'info');
});
