/*
 * 运行时 DEX 脱壳
 *
 * 适用场景：加固/壳在运行时解密并加载 DEX，静态 APK 里只能看到壳代码。
 * 做法：
 *   1. 记录 DexClassLoader / PathClassLoader / InMemoryDexClassLoader / DexFile
 *      的来源，帮助定位壳的加载点；
 *   2. 扫描本进程可读内存中的 DEX 头，把完整 DEX 通过 send() 的二进制通道
 *      交给 Badger 保存到 analysis/<包名>/dex_dump/；
 *   3. 默认只处理匿名内存和 /data/app、/data/data、/data/local/tmp 中的
 *      目标包路径，跳过 Android 系统框架 DEX。
 *
 * 边界：只导出已经以标准 DEX 格式出现在内存中的内容。VMP、Native 自解密、
 * 服务端下发、加密后尚未解密的 DEX 不能保证被导出；导出结果需人工确认。
 */
'use strict';

var TAG = '脱壳';
var MAX_DEX_BYTES = 32 * 1024 * 1024;
var MAX_TOTAL_BYTES = 192 * 1024 * 1024;
var MAX_DUMPS = 64;
var SCAN_AT_MS = [2500, 8000, 15000, 25000, 45000, 70000, 110000, 160000];
var scanning = false;
var scanAgain = false;
var dumped = {};
var dumpCount = 0;
var totalBytes = 0;
var seq = 0;
var packageName = '';

function log(level, message) {
    send({type: 'log', level: level, tag: TAG, msg: message});
}

function readU32(ptr, offset) {
    try {
        return ptr.add(offset).readU32();
    } catch (e) {
        return -1;
    }
}

function hexBytes(ptr, length) {
    try {
        var buffer = ptr.readByteArray(length);
        if (!buffer) {
            return '';
        }
        var bytes = new Uint8Array(buffer);
        var out = '';
        for (var i = 0; i < bytes.length; i++) {
            out += ('0' + bytes[i].toString(16)).slice(-2);
        }
        return out;
    } catch (e) {
        return '';
    }
}

function versionAt(ptr) {
    try {
        var bytes = new Uint8Array(ptr.add(4).readByteArray(3));
        return String.fromCharCode(bytes[0], bytes[1], bytes[2]);
    } catch (e) {
        return '';
    }
}

function currentPackage() {
    if (packageName) {
        return packageName;
    }
    try {
        packageName = String(Java.use('android.app.ActivityThread').currentPackageName() || '');
    } catch (e) {
        packageName = '';
    }
    return packageName;
}

function pathAllowed(path) {
    if (!path) {
        // 解密后的 DEX 常常位于匿名 rw- 内存，必须保留。
        return true;
    }
    if (/^\/(system|apex|vendor|product|odm|system_ext)\//.test(path)) {
        return false;
    }
    if (path.indexOf('/data/app/') === 0 ||
        path.indexOf('/data/data/') === 0 ||
        path.indexOf('/data/local/tmp/') === 0) {
        var pkg = currentPackage();
        if (pkg && path.indexOf(pkg) < 0) {
            return false;
        }
        return true;
    }
    // 只额外接受明确的 .dex/.apk/.zip 临时文件；其余文件映射视为系统库。
    return /\.(dex|apk|zip)$/i.test(path) && path.indexOf('/data/') === 0;
}

function dumpOne(addr, size, version, source, reason) {
    var signature = hexBytes(addr.add(12), 20);
    var key = signature + ':' + size;
    if (dumped[key]) {
        return;
    }
    if (dumpCount >= MAX_DUMPS) {
        return;
    }
    if (totalBytes + size > MAX_TOTAL_BYTES) {
        if (!dumped.__limit) {
            dumped.__limit = true;
            log('warning', '脱壳 DEX 总量达到 ' + (MAX_TOTAL_BYTES / 1024 / 1024) + ' MB，停止继续导出');
        }
        return;
    }
    var data = null;
    try {
        data = addr.readByteArray(size);
    } catch (e) {
        return;
    }
    if (!data) {
        return;
    }
    dumped[key] = true;
    dumpCount++;
    totalBytes += size;
    seq++;
    var name = 'badger_' + ('00' + seq).slice(-3) + '_' + version + '_' +
        (signature.slice(0, 8) || 'unknown') + '.dex';
    send({
        type: 'dex_dump',
        tag: TAG,
        name: name,
        size: size,
        version: version,
        source: source || 'anonymous',
        reason: reason || 'memory',
    }, data);
    log('success', '发现 DEX #' + seq + ' ' + version + ' ' +
        (size / 1024).toFixed(1) + ' KB · ' + (source || 'anonymous') +
        ' · 触发=' + (reason || 'memory'));
}

function scanMemory(reason) {
    if (scanning) {
        scanAgain = true;
        return;
    }
    if (dumpCount >= MAX_DUMPS || totalBytes >= MAX_TOTAL_BYTES) {
        return;
    }
    scanning = true;
    var started = Date.now();
    try {
        var ranges = [];
        ['r--', 'rw-'].forEach(function (protection) {
            try {
                ranges = ranges.concat(Process.enumerateRanges({
                    protection: protection,
                    coalesce: true,
                }));
            } catch (e) {
                try {
                    ranges = ranges.concat(Process.enumerateRanges(protection));
                } catch (ignored) {
                    // 某些旧版 Frida 不接受 protection 参数；下一轮再试。
                }
            }
        });
        var scanned = 0;
        for (var i = 0; i < ranges.length; i++) {
            var range = ranges[i];
            if (range.size <= 0 || range.size > 64 * 1024 * 1024) {
                continue;
            }
            var filePath = range.file && range.file.path ? String(range.file.path) : '';
            if (!pathAllowed(filePath)) {
                continue;
            }
            scanned += range.size;
            var hits = [];
            try {
                hits = Memory.scanSync(range.base, range.size, '64 65 78 0a');
            } catch (e) {
                continue;
            }
            for (var j = 0; j < hits.length; j++) {
                var addr = hits[j].address;
                try {
                    if (addr.add(7).readU8() !== 0) {
                        continue;
                    }
                    var version = versionAt(addr);
                    if (!/^0[3-9][0-9]$/.test(version)) {
                        continue;
                    }
                    var size = readU32(addr, 0x20);
                    var headerSize = readU32(addr, 0x24);
                    var endianTag = readU32(addr, 0x28);
                    if (size < 0x70 || size > MAX_DEX_BYTES ||
                        headerSize !== 0x70 || endianTag !== 0x12345678) {
                        continue;
                    }
                    var end = addr.add(size);
                    if (end.compare(range.base.add(range.size)) > 0) {
                        continue;
                    }
                    dumpOne(addr, size, version, filePath || 'anonymous', reason);
                } catch (e) {
                    // 某个地址读取失败不影响其余命中。
                }
            }
        }
        log('info', '内存扫描完成 · ' + (scanned / 1024 / 1024).toFixed(1) +
            ' MB · ' + ((Date.now() - started) / 1000).toFixed(1) + 's · 已导出 ' +
            dumpCount + ' 个 DEX');
    } catch (e) {
        log('warning', '内存扫描失败: ' + e);
    } finally {
        scanning = false;
        if (scanAgain) {
            scanAgain = false;
            setTimeout(function () {
                scanMemory('rescan');
            }, 700);
        }
    }
}

function scheduleScan(reason) {
    setTimeout(function () {
        scanMemory(reason);
    }, 500);
}

function describeArgument(value) {
    if (value === null || value === undefined) {
        return String(value);
    }
    try {
        return String(value);
    } catch (e) {
        return '<object>';
    }
}

function hookConstructor(className, label) {
    try {
        var clazz = Java.use(className);
        var ctor = clazz.$init;
        if (!ctor || !ctor.overloads) {
            return;
        }
        ctor.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var source = '';
                try {
                    source = describeArgument(arguments[0]);
                } catch (e) {
                    source = '<arg0>';
                }
                var result = overload.apply(this, arguments);
                log('info', label + ' 加载入口: ' + source);
                scheduleScan(label);
                return result;
            };
        });
    } catch (e) {
        // 目标可能没有这个类；保持静默，避免在启动阶段刷错误。
    }
}

function hookStatic(className, methodName, label) {
    try {
        var clazz = Java.use(className);
        var method = clazz[methodName];
        if (!method || !method.overloads) {
            return;
        }
        method.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var source = '';
                try {
                    source = describeArgument(arguments[0]);
                } catch (e) {
                    source = '<arg0>';
                }
                var result = overload.apply(this, arguments);
                log('info', label + ': ' + source);
                scheduleScan(label);
                return result;
            };
        });
    } catch (e) {
        // 同上：类/方法不存在时不影响其他 Hook。
    }
}

Java.perform(function () {
    currentPackage();
    log('info', '脱壳 Hook 已加载 · 目标包名=' + (packageName || '未知') +
        ' · 仅导出完整 DEX 头，最多 ' + (MAX_TOTAL_BYTES / 1024 / 1024) + ' MB');

    hookConstructor('dalvik.system.DexClassLoader', 'DexClassLoader');
    hookConstructor('dalvik.system.PathClassLoader', 'PathClassLoader');
    hookConstructor('dalvik.system.InMemoryDexClassLoader', 'InMemoryDexClassLoader');
    hookConstructor('dalvik.system.DelegateLastClassLoader', 'DelegateLastClassLoader');
    hookConstructor('dalvik.system.DexFile', 'DexFile');
    hookStatic('dalvik.system.DexFile', 'loadDex', 'DexFile.loadDex');

    SCAN_AT_MS.forEach(function (delay) {
        setTimeout(function () {
            scanMemory('startup+' + delay + 'ms');
        }, delay);
    });
});
