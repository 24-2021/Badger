/**
 * Badger — SQLite tracer
 *
 * Logs SQL text and bind arguments.  Results are not logged to avoid
 * dumping entire databases into the console.
 */
'use strict';

var TAG = 'SQLite';
var MAX_SQL = 2048;
var MAX_ARG = 256;

function log(msg, level) {
    send({type: 'log', level: level || 'info', tag: TAG, msg: String(msg)});
}

function clip(value, limit) {
    var text = String(value === null || value === undefined ? '<null>' : value);
    if (text.length > (limit || MAX_SQL)) {
        text = text.slice(0, limit || MAX_SQL) + '...';
    }
    return text;
}

function formatArgs(args) {
    var parts = [];
    for (var i = 0; i < args.length; i++) {
        var value = args[i];
        if (value === null || value === undefined) {
            parts.push('<null>');
        } else if (value.length !== undefined && typeof value !== 'string') {
            parts.push('[' + clip(value, 120) + ']');
        } else {
            parts.push(clip(value, MAX_ARG));
        }
    }
    return parts.join(', ');
}

function hookSql(methodName) {
    try {
        var DB = Java.use('android.database.sqlite.SQLiteDatabase');
        DB[methodName].overloads.forEach(function (overload) {
            overload.implementation = function () {
                var args = Array.prototype.slice.call(arguments);
                try {
                    var sql = '';
                    if (methodName === 'insert' || methodName === 'update' || methodName === 'delete') {
                        sql = args[0];
                    } else {
                        sql = args[0];
                    }
                    log(methodName + ': ' + clip(sql) + ' args=(' + formatArgs(args.slice(1)) + ')', 'info');
                } catch (e) {}
                return overload.call(this, ...args);
            };
        });
        log('已挂载: SQLiteDatabase.' + methodName, 'debug');
    } catch (e) {
        log('跳过 SQLiteDatabase.' + methodName + ': ' + e, 'debug');
    }
}

function hookStatement(methodName) {
    try {
        var Stmt = Java.use('android.database.sqlite.SQLiteStatement');
        Stmt[methodName].overloads.forEach(function (overload) {
            overload.implementation = function () {
                var args = Array.prototype.slice.call(arguments);
                var sql = '';
                try {
                    sql = String(this.toString());
                } catch (e) {}
                try {
                    log('SQLiteStatement.' + methodName + ' sql=' + clip(sql) +
                        ' args=(' + formatArgs(args) + ')', 'info');
                } catch (e) {}
                return overload.call(this, ...args);
            };
        });
        log('已挂载: SQLiteStatement.' + methodName, 'debug');
    } catch (e) {
        log('跳过 SQLiteStatement.' + methodName + ': ' + e, 'debug');
    }
}

Java.perform(function () {
    ['rawQuery', 'rawQueryWithFactory', 'execSQL', 'insert', 'insertOrThrow',
     'update', 'updateWithOnConflict', 'delete', 'query', 'queryWithFactory',
     'compileStatement'].forEach(hookSql);

    ['execute', 'executeInsert', 'executeUpdateDelete',
     'simpleQueryForLong', 'simpleQueryForString'].forEach(hookStatement);
});
