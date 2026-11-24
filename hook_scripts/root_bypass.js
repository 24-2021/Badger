/**
 * app-kai — root / environment detection bypass
 *
 * Hides the usual su/Magisk paths, spoofs build properties used by local
 * root checks and blocks PackageManager lookups for common root packages.
 * It cannot bypass server-side Play Integrity / SafetyNet verdicts.
 */
'use strict';

var TAG = 'Root';
var ROOT_PATHS = /(^|\/)(su|magisk|magiskhide|busybox|supersu|superuser|xposed|edxposed|lsposed|riru|frida)(\/|$)/i;
var ROOT_PACKAGES = /(magisk|supersu|superuser|topjohnwu|xposed|lsposed|riru|frida)/i;

function log(msg, level) {
    send({type: 'log', level: level || 'info', tag: TAG, msg: String(msg)});
}

Java.perform(function () {
    try {
        var File = Java.use('java.io.File');
        File.exists.implementation = function () {
            var path = '';
            try {
                path = String(this.getAbsolutePath());
            } catch (e) {}
            if (ROOT_PATHS.test(path)) {
                log('隐藏路径: ' + path, 'debug');
                return false;
            }
            return this.exists();
        };
        log('已挂载: File.exists', 'debug');
    } catch (e) {
        log('File.exists hook 失败: ' + e, 'error');
    }

    try {
        var Build = Java.use('android.os.Build');
        Build.TAGS.value = 'release-keys';
        Build.TYPE.value = 'user';
        Build.FINGERPRINT.value = String(Build.FINGERPRINT.value)
            .replace('test-keys', 'release-keys')
            .replace('eng.', 'user.');
        log('已伪装 Build.TAGS / TYPE / FINGERPRINT', 'debug');
    } catch (e) {
        log('Build 字段伪装失败: ' + e, 'debug');
    }

    try {
        var SystemProperties = Java.use('android.os.SystemProperties');
        var SAFE = {
            'ro.build.tags': 'release-keys',
            'ro.build.type': 'user',
            'ro.debuggable': '0',
            'ro.secure': '1',
            'service.adb.root': '0',
            'ro.kernel.qemu': '0'
        };
        SystemProperties.get.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var key = String(arguments[0]);
                if (SAFE.hasOwnProperty(key)) {
                    log('SystemProperties.get(' + key + ') -> ' + SAFE[key], 'debug');
                    return SAFE[key];
                }
                return overload.call(this, ...arguments);
            };
        });
        log('已挂载: SystemProperties.get', 'debug');
    } catch (e) {
        log('SystemProperties hook 失败: ' + e, 'debug');
    }

    try {
        var PM = Java.use('android.content.pm.PackageManager');
        var NameNotFound = Java.use('android.content.pm.PackageManager$NameNotFoundException');
        PM.getPackageInfo.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var name = String(arguments[0]);
                if (ROOT_PACKAGES.test(name)) {
                    log('隐藏包查询: ' + name, 'debug');
                    throw NameNotFound.$new(name);
                }
                return overload.call(this, ...arguments);
            };
        });
        log('已挂载: PackageManager.getPackageInfo', 'debug');
    } catch (e) {
        log('PackageManager hook 失败: ' + e, 'debug');
    }

    try {
        var Runtime = Java.use('java.lang.Runtime');
        Runtime.exec.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var command = '';
                try {
                    command = String(arguments[0]);
                } catch (e) {}
                if (/(^|\s)(su|which su|magisk|busybox)(\s|$)/i.test(command)) {
                    log('检测到 root 命令（仅记录，未拦截）: ' + command, 'warning');
                }
                return overload.call(this, ...arguments);
            };
        });
        log('已挂载: Runtime.exec（只记录）', 'debug');
    } catch (e) {
        log('Runtime.exec hook 失败: ' + e, 'debug');
    }
});
