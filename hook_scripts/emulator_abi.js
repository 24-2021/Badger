/**
 * Badger — emulator ABI compatibility for hardened packers
 *
 * Some packers (SecNeo / DexHelper) read the ELF header at /proc/self/exe to
 * decide which native library to load.  On an x86_64 emulator that path says
 * x86_64, so the packer requests libDexHelper-x86.so even when the APK only
 * ships arm64 libraries.  The result is:
 *
 *   UnsatisfiedLinkError: dlopen failed: library "libDexHelper-x86.so" not found
 *
 * This script patches the first 20-byte ELF header read from /proc/self/exe
 * so e_machine reports AArch64 (183).  The packer then loads its arm64
 * library through the normal native bridge.  Native hooks are installed
 * before the process resumes, so they run before the packer's class loader.
 *
 * Secondary fallback: rewrite DexHelper-x86 / DexHelper-x86_64 to DexHelper
 * on dlopen and library-path probes for packers that skip /proc/self/exe.
 *
 * Scope: ABI selection only.  A packer whose arm64 code is incompatible with
 * ndk_translation can still crash after the library loads; combine this with
 * anti_emulator.js when the target also checks emulator properties.
 */
'use strict';

var TAG = 'ABI';
var MAX_EVENTS = 200;
var events = 0;
var targetFd = -1;
var patchedFd = -1;

function log(message, level) {
    if (events++ > MAX_EVENTS) {
        if (events === MAX_EVENTS + 1) {
            send({type: 'log', level: 'warning', tag: TAG, msg: '日志数量达到上限，后续事件不再输出'});
        }
        return;
    }
    send({type: 'log', level: level || 'info', tag: TAG, msg: String(message)});
}

function replaceLibrary(path) {
    if (!path) {
        return path;
    }
    return String(path)
        .split('DexHelper-x86_64').join('DexHelper')
        .split('DexHelper-x86').join('DexHelper');
}

function hookPathFunction(name, pathIndex) {
    var address = null;
    try {
        address = Module.findExportByName(null, name);
    } catch (e) {
        return;
    }
    if (!address) {
        return;
    }
    try {
        Interceptor.attach(address, {
            onEnter: function (args) {
                try {
                    var original = args[pathIndex].readCString();
                    var fixed = replaceLibrary(original);
                    if (fixed !== original) {
                        args[pathIndex] = Memory.allocUtf8String(fixed);
                        log(name + ': ' + original + ' -> ' + fixed, 'debug');
                    }
                } catch (e) {
                }
            }
        });
        log('已挂载 ' + name, 'debug');
    } catch (e) {
        log('跳过 ' + name + ': ' + e, 'debug');
    }
}

function hookProcExe() {
    function markOpen(name, pathIndex) {
        var address = null;
        try {
            address = Module.findExportByName(null, name);
        } catch (e) {
            return;
        }
        if (!address) {
            return;
        }
        try {
            Interceptor.attach(address, {
                onEnter: function (args) {
                    try {
                        this.path = args[pathIndex].readCString();
                    } catch (e) {
                        this.path = '';
                    }
                },
                onLeave: function (retval) {
                    var fd = retval.toInt32();
                    if (this.path === '/proc/self/exe' && fd >= 0) {
                        targetFd = fd;
                        patchedFd = -1;
                        log(name + ' /proc/self/exe fd=' + fd, 'debug');
                    }
                }
            });
            log('已挂载 ' + name, 'debug');
        } catch (e) {
            log('跳过 ' + name + ': ' + e, 'debug');
        }
    }

    markOpen('open', 0);
    markOpen('openat', 1);
    markOpen('open64', 0);
    markOpen('openat64', 1);

    var readAddress = null;
    try {
        readAddress = Module.findExportByName(null, 'read');
    } catch (e) {
    }
    if (!readAddress) {
        log('未找到 read，无法伪装 /proc/self/exe', 'warning');
        return;
    }
    try {
        Interceptor.attach(readAddress, {
            onEnter: function (args) {
                this.fd = args[0].toInt32();
                this.buffer = args[1];
            },
            onLeave: function (retval) {
                var count = retval.toInt32();
                if (this.fd !== targetFd || count < 20 || patchedFd === targetFd) {
                    return;
                }
                try {
                    if (this.buffer.readU32() !== 0x464C457F) {
                        log('/proc/self/exe 读取内容不是 ELF，跳过', 'warning');
                        return;
                    }
                    var machine = this.buffer.add(18).readU16();
                    this.buffer.add(18).writeU16(0xB7); // EM_AARCH64
                    patchedFd = targetFd;
                    log('/proc/self/exe e_machine ' + machine + ' -> 183 (AArch64)', 'info');
                } catch (e) {
                    log('写入 /proc/self/exe 失败: ' + e, 'warning');
                }
            }
        });
        log('已挂载 read', 'debug');
    } catch (e) {
        log('挂载 read 失败: ' + e, 'warning');
    }
}

function hookJavaLoader() {
    // The native /proc/self/exe patch runs before the packer asks for a
    // library, so this Java fallback is only for packers that do not read
    // /proc/self/exe.  Java may not be ready yet; failure is harmless.
    try {
        var Runtime = Java.use('java.lang.Runtime');
        var original = Runtime.loadLibrary0.overload('java.lang.Class', 'java.lang.String');
        original.implementation = function (cls, name) {
            var fixed = replaceLibrary(name);
            if (fixed !== name) {
                log('System.loadLibrary: ' + name + ' -> ' + fixed, 'debug');
            }
            return original.call(this, cls, fixed);
        };
        log('已挂载 Java System.loadLibrary', 'debug');
    } catch (e) {
        log('跳过 Java System.loadLibrary: ' + e, 'debug');
    }
}

hookProcExe();
[
    'android_dlopen_ext',
    'dlopen',
    '__loader_dlopen',
    'android_load_sphal_library',
    'NativeBridgeLoadLibrary',
    'NativeBridgeLoadLibraryExt'
].forEach(function (name) {
    hookPathFunction(name, 0);
});
try {
    Java.perform(hookJavaLoader);
} catch (e) {
    log('Java bridge 尚不可用，仅使用 native 钩子', 'debug');
}
log('模拟器 ABI 兼容脚本已加载');
