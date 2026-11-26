/**
 * Badger — emulator detection bypass
 *
 * Spoofs the Java-visible hardware identity (Build / SystemProperties /
 * TelephonyManager / Settings.Secure), hides common emulator packages and
 * paths, and covers the same properties at the native __system_property_get
 * boundary.  Server-side Play Integrity / SafetyNet verdicts are not covered.
 *
 * Common AOSP emulator values (goldfish, ranchu, sdk_gphone, qemu) are
 * replaced with a Pixel 7 / panther identity.  ABI fields are deliberately
 * left untouched: x86_64 emulator processes cannot load arm64 native libs.
 */
'use strict';

var TAG = 'Emu';
var MAX_EVENTS = 200;
var events = 0;

var FAKE_BUILD = {
    MANUFACTURER: 'Google',
    BRAND: 'google',
    MODEL: 'Pixel 7',
    DEVICE: 'panther',
    PRODUCT: 'panther',
    HARDWARE: 'panther',
    BOARD: 'panther',
    BOOTLOADER: 'slider-1.0',
    FINGERPRINT: 'google/panther/panther:14/UQ1A.240205.004/11269751:user/release-keys',
    TAGS: 'release-keys',
    TYPE: 'user',
    USER: 'android-build',
    HOST: 'abfarm',
    DISPLAY: 'UQ1A.240205.004',
    ID: 'UQ1A.240205.004',
    SERIAL: 'HT7A1S0A1234'
};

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
    'ro.build.fingerprint': FAKE_BUILD.FINGERPRINT,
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
    'ro.serialno': FAKE_BUILD.SERIAL,
    'ro.boot.serialno': FAKE_BUILD.SERIAL,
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

// Segment or well-known filename markers.  Keep this list narrow: every
// hidden path can change how the target reads its own files.  Root markers
// are included so this script remains composable with root_bypass.js.
var EMULATOR_PATH = /(^|\/)(qemu_pipe|qemu_trace|qemud|qemu-props|goldfish|ranchu|su|magisk|magiskhide|magiskd|busybox|supersu|superuser|xposed|edxposed|lsposed|riru|frida|frida-server|ksu|kernelsu)(\/|$|[-_.])|libc_malloc_debug_qemu|libqemu|qemu_trace|qemud|qemu-props|goldfish/i;
var EMULATOR_PACKAGES = /(genymotion|bluestacks|bignox|nox|ldmnq|mumu|nemu|vbox|virtualbox|vmware|qemu|goldfish|android\.emulator|magisk|supersu|superuser|topjohnwu|xposed|lsposed|riru|frida|kernelsu|rootexplorer|rootbeer)/i;

var ANDROID_ID = 'a1b2c3d4e5f60718';
var IMEI = '356938035643809';
var IMSI = '310260123456789';
var SIM_SERIAL = '89014103211118510720';
var LINE1 = '+12025550123';
var OPERATOR = '310260';
var OPERATOR_NAME = 'T-Mobile';
var COUNTRY = 'us';

var FAKE_TELEPHONY = {
    getDeviceId: IMEI,
    getImei: IMEI,
    getMeid: IMEI,
    getSubscriberId: IMSI,
    getSimSerialNumber: SIM_SERIAL,
    getLine1Number: LINE1,
    getNetworkOperatorName: OPERATOR_NAME,
    getSimOperatorName: OPERATOR_NAME,
    getNetworkOperator: OPERATOR,
    getSimOperator: OPERATOR,
    getNetworkCountryIso: COUNTRY,
    getSimCountryIso: COUNTRY,
    getPhoneType: 1,
    getSimState: 5,
    getNetworkType: 13,
    getPhoneCount: 1,
    getSimCount: 1,
    isMultiSimEnabled: false
};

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

function isEmulatorPath(path) {
    return !!path && EMULATOR_PATH.test(String(path));
}

function fakeValue(key) {
    return FAKE_PROPS.hasOwnProperty(key) ? FAKE_PROPS[key] : null;
}

function propBoolean(value) {
    return value === '1' || value === 'true';
}

function propInt(value) {
    var parsed = parseInt(value, 10);
    return isNaN(parsed) ? 0 : parsed;
}

function hookPropertyGetters(SystemProperties) {
    SystemProperties.get.overloads.forEach(function (overload) {
        overload.implementation = function () {
            var key = String(arguments[0]);
            var value = fakeValue(key);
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
                    var value = fakeValue(key);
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

function hookFileChecks(File) {
    ['exists', 'isFile', 'isDirectory', 'canExecute', 'canRead'].forEach(function (name) {
        try {
            File[name].overloads.forEach(function (overload) {
                overload.implementation = function () {
                    var path = '';
                    try {
                        path = String(this.getAbsolutePath());
                    } catch (e) {}
                    if (isEmulatorPath(path)) {
                        log('隐藏模拟器路径: ' + path, 'debug');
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
            var path = '';
            try {
                path = String(this.getAbsolutePath());
            } catch (e) {}
            return isEmulatorPath(path) ? 0 : length.call(this);
        };
    } catch (e) {
        log('跳过 File.length: ' + e, 'debug');
    }
}

function hookPackageManager() {
    var PM = Java.use('android.content.pm.PackageManager');
    var NameNotFound = Java.use('android.content.pm.PackageManager$NameNotFoundException');

    ['getPackageInfo', 'getApplicationInfo'].forEach(function (name) {
        PM[name].overloads.forEach(function (overload) {
            overload.implementation = function () {
                var packageName = String(arguments[0]);
                if (EMULATOR_PACKAGES.test(packageName)) {
                    log('隐藏模拟器包查询: ' + packageName, 'debug');
                    throw NameNotFound.$new(packageName);
                }
                return overload.call(this, ...arguments);
            };
        });
    });
}

function hookTelephony() {
    var TelephonyManager = Java.use('android.telephony.TelephonyManager');
    Object.keys(FAKE_TELEPHONY).forEach(function (name) {
        try {
            TelephonyManager[name].overloads.forEach(function (overload) {
                overload.implementation = function () {
                    return FAKE_TELEPHONY[name];
                };
            });
        } catch (e) {
            log('跳过 TelephonyManager.' + name + ': ' + e, 'debug');
        }
    });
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
            var value = fakeValue(this.key);
            if (value === null) {
                return;
            }
            try {
                this.buffer.writeUtf8String(value);
                retval.replace(value.length);
                log('native 属性 ' + this.key + ' -> ' + value, 'debug');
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
                        this.hidden = isEmulatorPath(this.path);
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
    guarded('Build 字段', function () {
        var Build = Java.use('android.os.Build');
        Object.keys(FAKE_BUILD).forEach(function (key) {
            try {
                if (Build[key] !== undefined) {
                    Build[key].value = FAKE_BUILD[key];
                }
            } catch (e) {
                log('Build.' + key + ' 不可写: ' + e, 'debug');
            }
        });
        try {
            Build.getSerial.implementation = function () {
                return FAKE_BUILD.SERIAL;
            };
        } catch (e) {
            log('跳过 Build.getSerial: ' + e, 'debug');
        }
    });

    guarded('SystemProperties.get / getBoolean / getInt', function () {
        hookPropertyGetters(Java.use('android.os.SystemProperties'));
    });

    guarded('File.exists / isFile / isDirectory / canExecute', function () {
        hookFileChecks(Java.use('java.io.File'));
    });

    guarded('android.system.Os.access', function () {
        var Os = Java.use('android.system.Os');
        var access = Os.access.overload('java.lang.String', 'int');
        access.implementation = function (path, mode) {
            if (isEmulatorPath(path)) {
                log('隐藏 Os.access: ' + path, 'debug');
                return -1;
            }
            return access.call(this, path, mode);
        };
    });

    guarded('PackageManager 模拟器包查询', hookPackageManager);
    guarded('TelephonyManager 设备标识', hookTelephony);

    guarded('Settings.Secure.ANDROID_ID', function () {
        var Secure = Java.use('android.provider.Settings$Secure');
        var getString = Secure.getString.overload('android.content.ContentResolver', 'java.lang.String');
        getString.implementation = function (resolver, name) {
            if (String(name) === 'android_id') {
                return ANDROID_ID;
            }
            return getString.call(this, resolver, name);
        };
    });

    guarded('ActivityManager.isRunningInTestHarness', function () {
        var ActivityManager = Java.use('android.app.ActivityManager');
        ActivityManager.isRunningInTestHarness.implementation = function () {
            return false;
        };
    });
});

hookNativeProperty();
hookNativePaths();
log('模拟器检测绕过已加载；不覆盖 Play Integrity / SafetyNet 服务端判定', 'info');
