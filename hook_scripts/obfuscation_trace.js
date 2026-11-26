/*
 * 混淆辅助追踪
 *
 * 目标不是“自动反混淆”，而是把运行时才出现的类名、反射入口和动态代理
 * 暴露出来，帮助定位加固壳、字符串解密、插件化加载和混淆后的调用链。
 *
 * 只记录类名、方法名、参数个数等元数据，不读取参数内容，不修改返回值。
 * 日志数量有上限，避免高频反射把 Badger 会话刷爆。
 */
'use strict';

var TAG = '混淆';
var MAX_TOTAL = 4000;
var MAX_LOAD = 1200;
var MAX_REFLECT = 1200;
var MAX_PROXY = 300;
var total = 0;
var counts = {load: 0, reflect: 0, proxy: 0};
var seen = Object.create(null);

function isFramework(name) {
    return /^(java|javax|sun|jdk|dalvik|android|androidx|kotlin|kotlinx|com\.android|org\.json|org\.apache|org\.bouncycastle|org\.jetbrains)\./.test(name);
}

function logOnce(category, key, message) {
    if (counts[category] >= (category === 'proxy' ? MAX_PROXY : category === 'load' ? MAX_LOAD : MAX_REFLECT)) {
        return;
    }
    if (total >= MAX_TOTAL) {
        if (!seen.__limit) {
            seen.__limit = true;
            send({type: 'log', level: 'warning', tag: TAG, msg: '追踪日志达到上限，后续条目已省略'});
        }
        return;
    }
    if (key) {
        if (seen[key]) {
            return;
        }
        seen[key] = true;
    }
    counts[category]++;
    total++;
    send({type: 'log', level: 'info', tag: TAG, msg: message});
}

function safeName(value) {
    try {
        return String(value);
    } catch (e) {
        return '<unknown>';
    }
}

function declaringName(object, fallback) {
    try {
        return safeName(object.getDeclaringClass().getName());
    } catch (e) {
        return fallback;
    }
}

function hookLoadClass() {
    try {
        var loader = Java.use('java.lang.ClassLoader');
        loader.loadClass.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var name = safeName(arguments[0]);
                if (!isFramework(name)) {
                    logOnce('load', 'load:' + name, 'ClassLoader.loadClass ' + name);
                }
                return overload.apply(this, arguments);
            };
        });
    } catch (e) {
        send({type: 'log', level: 'warning', tag: TAG, msg: 'ClassLoader Hook 失败: ' + e});
    }
}

function hookFindClass() {
    try {
        var loader = Java.use('java.lang.ClassLoader');
        loader.findClass.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var name = safeName(arguments[0]);
                if (!isFramework(name)) {
                    logOnce('load', 'find:' + name, 'ClassLoader.findClass ' + name);
                }
                return overload.apply(this, arguments);
            };
        });
    } catch (e) {
        // findClass 在部分实现中不可见；不影响 loadClass 追踪。
    }
}

function hookForName() {
    try {
        var clazz = Java.use('java.lang.Class');
        clazz.forName.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var name = safeName(arguments[0]);
                if (!isFramework(name)) {
                    logOnce('load', 'forName:' + name, 'Class.forName ' + name);
                }
                return overload.apply(this, arguments);
            };
        });
    } catch (e) {
        send({type: 'log', level: 'warning', tag: TAG, msg: 'Class.forName Hook 失败: ' + e});
    }
}

function hookMethodInvoke() {
    try {
        var method = Java.use('java.lang.reflect.Method');
        method.invoke.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var owner = declaringName(this, '<unknown>');
                var name = '<unknown>';
                try {
                    name = safeName(this.getName());
                } catch (e) {
                    // 保留 owner，继续调用原始方法。
                }
                if (!isFramework(owner)) {
                    logOnce('reflect', 'invoke:' + owner + '#' + name,
                        'Method.invoke ' + owner + '#' + name + ' args=' + (arguments[1] ? arguments[1].length : 0));
                }
                return overload.apply(this, arguments);
            };
        });
    } catch (e) {
        send({type: 'log', level: 'warning', tag: TAG, msg: 'Method.invoke Hook 失败: ' + e});
    }
}

function hookConstructorNewInstance() {
    try {
        var ctor = Java.use('java.lang.reflect.Constructor');
        ctor.newInstance.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var owner = '<unknown>';
                try {
                    owner = safeName(this.getDeclaringClass().getName());
                } catch (e) {
                    owner = '<unknown>';
                }
                if (!isFramework(owner)) {
                    logOnce('reflect', 'new:' + owner,
                        'Constructor.newInstance ' + owner + ' args=' + (arguments[0] ? arguments[0].length : 0));
                }
                return overload.apply(this, arguments);
            };
        });
    } catch (e) {
        send({type: 'log', level: 'warning', tag: TAG, msg: 'Constructor Hook 失败: ' + e});
    }
}

function hookProxy() {
    try {
        var proxy = Java.use('java.lang.reflect.Proxy');
        proxy.newProxyInstance.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var names = [];
                try {
                    var interfaces = arguments[1];
                    for (var i = 0; i < interfaces.length && i < 8; i++) {
                        names.push(safeName(interfaces[i].getName()));
                    }
                } catch (e) {
                    names.push('<unknown>');
                }
                logOnce('proxy', 'proxy:' + names.join(','), 'Proxy.newProxyInstance ' + names.join(', '));
                return overload.apply(this, arguments);
            };
        });
    } catch (e) {
        send({type: 'log', level: 'warning', tag: TAG, msg: 'Proxy Hook 失败: ' + e});
    }
}

function hookDexFileLoadClass() {
    try {
        var dexFile = Java.use('dalvik.system.DexFile');
        dexFile.loadClass.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var name = safeName(arguments[0]);
                if (!isFramework(name)) {
                    logOnce('load', 'dex:' + name, 'DexFile.loadClass ' + name);
                }
                return overload.apply(this, arguments);
            };
        });
    } catch (e) {
        // 某些 Android 版本没有 DexFile.loadClass；忽略。
    }
}

Java.perform(function () {
    send({
        type: 'log',
        level: 'info',
        tag: TAG,
        msg: '混淆辅助追踪已加载 · 记录类加载/反射/动态代理，日志上限 ' + MAX_TOTAL,
    });
    hookLoadClass();
    hookFindClass();
    hookForName();
    hookMethodInvoke();
    hookConstructorNewInstance();
    hookProxy();
    hookDexFileLoadClass();
});
