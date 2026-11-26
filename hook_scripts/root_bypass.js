/**
 * Badger — root / environment detection bypass
 *
 * Hides su/Magisk/KernelSU paths at the Java and libc boundaries, filters
 * root packages, spoofs the build properties used by local root checks, and
 * returns a harmless failing process for `su`-style commands.  Server-side
 * Play Integrity / SafetyNet verdicts are not covered.
 */
'use strict';

var TAG = 'Root';
var MAX_EVENTS = 200;
var events = 0;

// Segment markers, including the common daemon / server suffixes and the
// emulator markers used by anti_emulator.js.  Sharing the union keeps either
// script effective when both are merged by the GUI.
var ROOT_PATHS = /(^|\/)(qemu_pipe|qemu_trace|qemud|qemu-props|goldfish|ranchu|su|magisk|magiskhide|magiskd|busybox|supersu|superuser|xposed|edxposed|lsposed|riru|frida|frida-server|ksu|kernelsu)(\/|$|[-_.])|libc_malloc_debug_qemu|libqemu|qemu_trace|qemud|qemu-props|goldfish/i;
var ROOT_PACKAGES = /(genymotion|bluestacks|bignox|nox|ldmnq|mumu|nemu|vbox|virtualbox|vmware|qemu|goldfish|android\.emulator|magisk|supersu|superuser|topjohnwu|xposed|lsposed|riru|frida|kernelsu|rootexplorer|rootbeer)/i;
var ROOT_COMMAND = /(^|[\s\[\/"'])(su|magisk|magiskhide|busybox|ksu|kernelsu|which\s+su)(?=[\s\]\/"',]|$)/i;

var FAKE_PROPS = {
    'ro.kernel.qemu': '0',
    'ro.boot.qemu': '0',
    'ro.boot.qemu.avd_name': '',
    'ro.hardware': 'panther',
    'ro.boot.hardware': 'panther',
    'ro.product.model': 'Pixel 7',
    'ro.product.manufacturer': 'Google',
    'ro.product.brand': 'google',
    'ro.product.device': 'panther',
    'ro.product.name': 'panther',
    'ro.build.fingerprint': 'google/panther/panther:14/UQ1A.240205.004/11269751:user/release-keys',
    'ro.build.tags': 'release-keys',
    'ro.build.type': 'user',
    'ro.build.characteristics': 'default',
    'ro.debuggable': '0',
    'ro.secure': '1',
    'ro.adb.secure': '1',
    'service.adb.root': '0',
    'ro.boot.verifiedbootstate': 'green',
    'ro.boot.flash.locked': '1',
    'ro.boot.veritymode': 'enforcing',
    'ro.boot.warranty_bit': '0',
    'ro.warranty_bit': '0',
    'ro.serialno': 'HT7A1S0A1234',
    'ro.boot.serialno': 'HT7A1S0A1234',
    'ro.dalvik.vm.native.bridge': '0',
    'ro.enable.native.bridge.exec': '0',
    'init.svc.qemud': 'stopped',
    'init.svc.qemu-props': 'stopped',
    'gsm.sim.operator.alpha': 'T-Mobile',
    'gsm.operator.alpha': 'T-Mobile',
    'gsm.sim.operator.iso-country': 'us',
    'gsm.operator.iso-country': 'us',
    'gsm.sim.operator.numeric': '310260',
    'gsm.operator.numeric': '310260'
};

var inFakeProcess = false;

function log(msg, level) {
    if (events++ > MAX_EVENTS) {
        if (events === MAX_EVENTS + 1) {
            send({type: 'log', level: 'warning', tag: TAG, msg: '日志数量达到上限，后续隐藏事件不再输出'});
        }
        return;
    }
    send({type: 'log', level: level || 'info', tag: TAG, msg: String(msg)});
}

function guarded(label, fn) {
    try {
        fn();
        log('已挂载: ' + label, 'debug');
    } catch (e) {
        log('跳过 ' + label + ': ' + e, 'debug');
    }
}

function pathOf(file) {
    try {
        return String(file.getAbsolutePath());
    } catch (e) {
        return '';
    }
}

function isRootPath(path) {
    return !!path && ROOT_PATHS.test(String(path));
}

function propertyValue(key) {
    return FAKE_PROPS.hasOwnProperty(key) ? FAKE_PROPS[key] : null;
}

function propBoolean(value) {
    return value === '1' || value === 'true';
}

function propInt(value) {
    var parsed = parseInt(value, 10);
    return isNaN(parsed) ? 0 : parsed;
}

function hookFileChecks(File) {
    ['exists', 'isFile', 'isDirectory', 'canExecute', 'canRead'].forEach(function (name) {
        try {
            File[name].overloads.forEach(function (overload) {
                overload.implementation = function () {
                    var path = pathOf(this);
                    if (isRootPath(path)) {
                        log('隐藏 root 路径: ' + path, 'debug');
                        return false;
                    }
                    return overload.call(this, ...arguments);
                };
            });
        } catch (e) {
            log('跳过 File.' + name + ': ' + e, 'debug');
        }
    });

    try {
        var length = File.length.overload();
        length.implementation = function () {
            var path = pathOf(this);
            return isRootPath(path) ? 0 : length.call(this);
        };
    } catch (e) {
        log('跳过 File.length: ' + e, 'debug');
    }

    // Directory listings are another common RootBeer-style check.
    try {
        var listFiles = File.listFiles.overload();
        listFiles.implementation = function () {
            var files = listFiles.call(this);
            if (!files || isRootPath(pathOf(this))) {
                return files ? Java.array('java.io.File', []) : files;
            }
            var kept = [];
            var changed = false;
            for (var i = 0; i < files.length; i++) {
                if (isRootPath(pathOf(files[i]))) {
                    changed = true;
                } else {
                    kept.push(files[i]);
                }
            }
            return changed ? Java.array('java.io.File', kept) : files;
        };
    } catch (e) {
        log('跳过 File.listFiles: ' + e, 'debug');
    }

    try {
        var list = File.list.overload();
        list.implementation = function () {
            var names = list.call(this);
            if (!names || isRootPath(pathOf(this))) {
                return names ? Java.array('java.lang.String', []) : names;
            }
            var kept = [];
            var changed = false;
            for (var i = 0; i < names.length; i++) {
                if (isRootPath('/' + String(names[i]))) {
                    changed = true;
                } else {
                    kept.push(names[i]);
                }
            }
            return changed ? Java.array('java.lang.String', kept) : names;
        };
    } catch (e) {
        log('跳过 File.list: ' + e, 'debug');
    }
}

function hookBuild() {
    var Build = Java.use('android.os.Build');
    Build.TAGS.value = 'release-keys';
    Build.TYPE.value = 'user';
    Build.FINGERPRINT.value = String(Build.FINGERPRINT.value)
        .replace('test-keys', 'release-keys')
        .replace('eng.', 'user.');
    log('已伪装 Build.TAGS / TYPE / FINGERPRINT', 'debug');
}

function hookSystemProperties(SystemProperties) {
    SystemProperties.get.overloads.forEach(function (overload) {
        overload.implementation = function () {
            var key = String(arguments[0]);
            var value = propertyValue(key);
            if (value !== null) {
                log('SystemProperties.get(' + key + ') -> ' + value, 'debug');
                return value;
            }
            return overload.call(this, ...arguments);
        };
    });

    ['getBoolean', 'getInt', 'getLong'].forEach(function (name) {
        try {
            SystemProperties[name].overloads.forEach(function (overload) {
                overload.implementation = function () {
                    var key = String(arguments[0]);
                    var value = propertyValue(key);
                    if (value === null) {
                        return overload.call(this, ...arguments);
                    }
                    if (name === 'getBoolean') {
                        return propBoolean(value);
                    }
                    if (name === 'getInt') {
                        return propInt(value);
                    }
                    return Java.use('java.lang.Long').parseLong(value);
                };
            });
        } catch (e) {
            log('跳过 SystemProperties.' + name + ': ' + e, 'debug');
        }
    });
}

function packageNameOf(info) {
    try {
        return String(info.packageName.value);
    } catch (e) {
        try {
            return String(info.packageName);
        } catch (ignored) {
            return '';
        }
    }
}

function hookPackageManager() {
    var PM = Java.use('android.content.pm.PackageManager');
    var NameNotFound = Java.use('android.content.pm.PackageManager$NameNotFoundException');

    ['getPackageInfo', 'getApplicationInfo'].forEach(function (name) {
        PM[name].overloads.forEach(function (overload) {
            overload.implementation = function () {
                var packageName = String(arguments[0]);
                if (ROOT_PACKAGES.test(packageName)) {
                    log('隐藏 root 包查询: ' + packageName, 'debug');
                    throw NameNotFound.$new(packageName);
                }
                return overload.call(this, ...arguments);
            };
        });
    });

    ['getInstalledPackages', 'getInstalledApplications'].forEach(function (name) {
        try {
            PM[name].overloads.forEach(function (overload) {
                overload.implementation = function () {
                    var list = overload.call(this, ...arguments);
                    try {
                        for (var i = list.size() - 1; i >= 0; i--) {
                            var packageName = packageNameOf(list.get(i));
                            if (ROOT_PACKAGES.test(packageName)) {
                                log('从列表隐藏 root 包: ' + packageName, 'debug');
                                list.remove(i);
                            }
                        }
                    } catch (e) {
                        log('过滤 ' + name + ' 失败: ' + e, 'debug');
                    }
                    return list;
                };
            });
        } catch (e) {
            log('跳过 PackageManager.' + name + ': ' + e, 'debug');
        }
    });
}

function describeCommand(value) {
    if (value === null || value === undefined) {
        return '';
    }
    try {
        if (value.getClass && value.getClass().isArray()) {
            return String(Java.use('java.util.Arrays').toString(value));
        }
    } catch (e) {}
    return String(value);
}

// Returns a real Process for `/system/bin/sh -c 'exit 127'`: root probes see
// an empty stream and a non-zero exit code instead of a working su binary.
function fakeProcess() {
    inFakeProcess = true;
    try {
        var Runtime = Java.use('java.lang.Runtime');
        return Runtime.getRuntime().exec(Java.array('java.lang.String', ['/system/bin/sh', '-c', 'exit 127']));
    } finally {
        inFakeProcess = false;
    }
}

function hookRuntimeExec() {
    var Runtime = Java.use('java.lang.Runtime');
    Runtime.exec.overloads.forEach(function (overload) {
        overload.implementation = function () {
            if (inFakeProcess) {
                return overload.call(this, ...arguments);
            }
            var command = describeCommand(arguments[0]);
            if (ROOT_COMMAND.test(command)) {
                log('拦截 root 命令: ' + command, 'warning');
                try {
                    return fakeProcess();
                } catch (e) {
                    throw Java.use('java.io.IOException').$new('su: permission denied');
                }
            }
            return overload.call(this, ...arguments);
        };
    });
}

function describeList(list) {
    var parts = [];
    try {
        for (var i = 0; i < list.size(); i++) {
            parts.push(String(list.get(i)));
        }
    } catch (e) {}
    return parts.join(' ');
}

function hookProcessBuilder() {
    var ProcessBuilder = Java.use('java.lang.ProcessBuilder');
    ProcessBuilder.start.overloads.forEach(function (overload) {
        overload.implementation = function () {
            var command = '';
            try {
                command = describeList(this.command());
            } catch (e) {}
            if (!inFakeProcess && ROOT_COMMAND.test(command)) {
                log('拦截 ProcessBuilder root 命令: ' + command, 'warning');
                try {
                    return fakeProcess();
                } catch (e) {
                    throw Java.use('java.io.IOException').$new('su: permission denied');
                }
            }
            return overload.call(this, ...arguments);
        };
    });
}

function hookSettings() {
    var Global = Java.use('android.provider.Settings$Global');
    var getInt = Global.getInt.overload('android.content.ContentResolver', 'java.lang.String', 'int');
    getInt.implementation = function (resolver, name, defaultValue) {
        var key = String(name);
        if (key === 'adb_enabled' || key === 'development_settings_enabled') {
            return 0;
        }
        return getInt.call(this, resolver, name, defaultValue);
    };
}

function hookNativeProperty() {
    var address = Module.findExportByName(null, '__system_property_get');
    if (address === null) {
        log('未找到 __system_property_get，跳过 native 属性伪装', 'debug');
        return;
    }
    Interceptor.attach(address, {
        onEnter: function (args) {
            this.key = null;
            this.buffer = args[1];
            try {
                this.key = args[0].readCString();
            } catch (e) {}
        },
        onLeave: function (retval) {
            if (!this.key || this.buffer === null) {
                return;
            }
            var value = propertyValue(this.key);
            if (value === null) {
                return;
            }
            try {
                this.buffer.writeUtf8String(value);
                retval.replace(value.length);
            } catch (e) {}
        }
    });
    log('已挂载: __system_property_get', 'debug');
}

function hookNativePaths() {
    var targets = [
        ['access', 0, false],
        ['open', 0, false],
        ['open64', 0, false],
        ['openat', 1, false],
        ['openat64', 1, false],
        ['stat', 0, false],
        ['stat64', 0, false],
        ['lstat', 0, false],
        ['lstat64', 0, false],
        ['__statfs', 0, false],
        ['statfs', 0, false],
        ['fopen', 0, true],
        ['fopen64', 0, true],
        ['opendir', 0, true],
        ['realpath', 0, true]
    ];

    targets.forEach(function (target) {
        var name = target[0];
        var pathIndex = target[1];
        var returnsPointer = target[2];
        var address = Module.findExportByName(null, name);
        if (address === null) {
            return;
        }
        Interceptor.attach(address, {
            onEnter: function (args) {
                this.path = null;
                this.hidden = false;
                try {
                    if (args[pathIndex] !== null) {
                        this.path = args[pathIndex].readCString();
                        this.hidden = isRootPath(this.path);
                    }
                } catch (e) {}
            },
            onLeave: function (retval) {
                if (!this.hidden) {
                    return;
                }
                retval.replace(returnsPointer ? ptr(0) : -1);
                log('native 隐藏 ' + name + '(' + this.path + ')', 'debug');
            }
        });
    });
    log('已挂载: native 文件路径隐藏', 'debug');
}

Java.perform(function () {
    guarded('File.exists / isFile / isDirectory / canExecute / list', function () {
        hookFileChecks(Java.use('java.io.File'));
    });

    guarded('Build.TAGS / TYPE / FINGERPRINT', hookBuild);

    guarded('SystemProperties.get / getBoolean / getInt', function () {
        hookSystemProperties(Java.use('android.os.SystemProperties'));
    });

    guarded('android.system.Os.access', function () {
        var Os = Java.use('android.system.Os');
        var access = Os.access.overload('java.lang.String', 'int');
        access.implementation = function (path, mode) {
            if (isRootPath(path)) {
                log('隐藏 Os.access: ' + path, 'debug');
                return -1;
            }
            return access.call(this, path, mode);
        };
    });

    guarded('PackageManager root 包查询', hookPackageManager);
    guarded('Runtime.exec root 命令', hookRuntimeExec);
    guarded('ProcessBuilder.start root 命令', hookProcessBuilder);
    guarded('Settings.Global adb_enabled', hookSettings);
});

hookNativeProperty();
hookNativePaths();
log('Root 检测绕过已加载；不覆盖 Play Integrity / SafetyNet 服务端判定', 'info');
