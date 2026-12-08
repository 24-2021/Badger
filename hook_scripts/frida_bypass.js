/**
 * Badger — Frida detection bypass (experimental)
 *
 * Covers the common local checks that identify an injected Frida agent:
 *   - Java: Debug/system properties, frida packages/processes, frida files,
 *     thread names and shell commands used by `ps | grep frida`.
 *   - Native: /proc maps/status/task/net reads, readlink targets, frida port
 *     connect attempts, dl_iterate_phdr module names, thread names,
 *     ptrace(PTRACE_TRACEME) and frida-server file probes.
 *
 * The /proc sanitizer replaces markers with same-length innocuous text, so
 * line parsers still see well-formed maps/status records.  It does not cover
 * kernel modules, a separate root process, server-side integrity verdicts,
 * direct syscalls, memory scans for agent bytes, or a custom /proc parser
 * that bypasses libc.
 */
'use strict';

var TAG = 'FridaBypass';
var MAX_EVENTS = 300;
var events = 0;
var fdPaths = {};
var loggedPaths = {};
var inFakeProcess = false;

var FRIDA_PATH = /(^|[\/._-])(frida(?:-server|-agent|-gadget|-helper)?|libfrida|libgum|re\.frida\.server|gum-js-loop|linjector)([\/._-]|$)/i;
var FRIDA_PACKAGE = /(frida|gum-js-loop|linjector|re\.frida)/i;
var FRIDA_COMMAND = /(frida|libgum|27042|27043|gum-js|linjector|re\.frida)/i;
var PROC_READ = /^\/proc\/(?:self|thread-self|\d+)\/(?:maps|smaps|smaps_rollup|status|cmdline|stat|comm|task\/[^/]+\/comm|net\/(?:tcp|tcp6|unix))$|^\/proc\/net\/(?:tcp|tcp6|unix)$/;

// Longest markers first: "frida-server" must be replaced before "frida".
// Every pair has equal length so file offsets and read() lengths stay valid.
var REPLACEMENTS = [
    ['re.frida.server', 're.bdata.server'],
    ['frida-gadget', 'bdata-gadget'],
    ['frida-server', 'bdata-server'],
    ['frida-agent', 'bdata-agent'],
    ['frida-helper', 'bdata-helper'],
    ['gum-js-loop', 'badger-loop'],
    ['pool-frida', 'pool-bdata'],
    ['linjector', 'linker_xx'],
    ['libfrida', 'libbdata'],
    ['libgum', 'libbum'],
    ['frida', 'bdata'],
    ['Frida', 'Bdata'],
    ['FRIDA', 'BDATA'],
    ['gmain', 'bmain'],
    ['gdbus', 'bdbus'],
    ['27042', '12345'],
    ['27043', '12346']
];

// /proc/net/tcp reports ports in hex; Frida's defaults are 0x69A2/0x69A3.
var NET_HEX = [
    ['69A2', '3039'], ['69a2', '3039'],
    ['69A3', '303A'], ['69a3', '303A']
];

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

function replaceAll(text, from, to) {
    return text.split(from).join(to);
}

function pathOf(file) {
    try {
        return String(file.getAbsolutePath());
    } catch (e) {
        return '';
    }
}

function isFridaPath(path) {
    return !!path && path.indexOf('/proc/') !== 0 && FRIDA_PATH.test(String(path));
}

function isSensitiveProcPath(path) {
    return !!path && PROC_READ.test(String(path));
}

function sanitizeText(text, path) {
    if (!text) {
        return text;
    }
    for (var i = 0; i < REPLACEMENTS.length; i++) {
        text = replaceAll(text, REPLACEMENTS[i][0], REPLACEMENTS[i][1]);
    }
    if (path && /\/net\/(?:tcp|tcp6|unix)$/.test(String(path))) {
        for (var j = 0; j < NET_HEX.length; j++) {
            text = replaceAll(text, NET_HEX[j][0], NET_HEX[j][1]);
        }
    }
    var at = 0;
    while ((at = text.indexOf('TracerPid:', at)) !== -1) {
        var pos = at + 10;
        while (pos < text.length && (text.charAt(pos) === ' ' || text.charAt(pos) === '\t')) {
            pos++;
        }
        while (pos < text.length && text.charAt(pos) >= '0' && text.charAt(pos) <= '9') {
            text = text.substring(0, pos) + '0' + text.substring(pos + 1);
            pos++;
        }
        at = pos;
    }
    return text;
}

function utf8Length(text) {
    var length = 0;
    for (var i = 0; i < text.length; i++) {
        var code = text.charCodeAt(i);
        if (code < 0x80) {
            length += 1;
        } else if (code < 0x800) {
            length += 2;
        } else if (code >= 0xD800 && code <= 0xDBFF && i + 1 < text.length) {
            var next = text.charCodeAt(i + 1);
            if (next >= 0xDC00 && next <= 0xDFFF) {
                length += 4;
                i++;
            } else {
                length += 3;
            }
        } else {
            length += 3;
        }
    }
    return length;
}

function writeSanitized(pointer, text) {
    if (!pointer || !text) {
        return;
    }
    var tmp = Memory.allocUtf8String(text);
    pointer.writeByteArray(tmp.readByteArray(utf8Length(text)));
}

function noteHidden(label, path) {
    if (!loggedPaths[path]) {
        loggedPaths[path] = true;
        log(label + ': ' + path, 'debug');
    }
}

// Track fd -> /proc path for open/openat, then sanitize matching read/pread.
function hookOpen(name, pathIndex, hideFridaFile) {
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
                    this.hidden = hideFridaFile && isFridaPath(this.path);
                }
            } catch (e) {}
        },
        onLeave: function (retval) {
            if (this.hidden) {
                retval.replace(ptr(-1));
                noteHidden('native 隐藏 ' + name, this.path);
                return;
            }
            try {
                var fd = retval.toInt32();
                if (this.path && fd >= 0 && isSensitiveProcPath(this.path)) {
                    fdPaths[fd] = this.path;
                }
            } catch (e) {}
        }
    });
}

function hookRead(name) {
    var address = Module.findExportByName(null, name);
    if (address === null) {
        return;
    }
    Interceptor.attach(address, {
        onEnter: function (args) {
            this.fd = args[0].toInt32();
            this.buf = args[1];
            this.path = fdPaths[this.fd] || null;
        },
        onLeave: function (retval) {
            var n = retval.toInt32();
            if (n <= 0 || !this.path || !this.buf) {
                return;
            }
            try {
                var original = this.buf.readCString(n);
                var sanitized = sanitizeText(original, this.path);
                if (sanitized !== original) {
                    writeSanitized(this.buf, sanitized);
                    noteHidden('native 清理读取', this.path);
                }
            } catch (e) {}
        }
    });
}

function hookNativeFiles() {
    hookOpen('open', 0, true);
    hookOpen('open64', 0, true);
    hookOpen('openat', 1, true);
    hookOpen('openat64', 1, true);
    hookRead('read');
    hookRead('pread64');

    var closeAddress = Module.findExportByName(null, 'close');
    if (closeAddress !== null) {
        Interceptor.attach(closeAddress, {
            onEnter: function (args) {
                try {
                    delete fdPaths[args[0].toInt32()];
                } catch (e) {}
            }
        });
    }

    var fgetsAddress = Module.findExportByName(null, 'fgets');
    if (fgetsAddress !== null) {
        Interceptor.attach(fgetsAddress, {
            onEnter: function (args) {
                this.buf = args[0];
            },
            onLeave: function (retval) {
                if (retval.isNull() || !this.buf) {
                    return;
                }
                try {
                    var original = this.buf.readCString();
                    var sanitized = sanitizeText(original, null);
                    if (sanitized !== original) {
                        writeSanitized(this.buf, sanitized);
                    }
                } catch (e) {}
            }
        });
    }

    ['access', 'stat', 'lstat', 'stat64', 'lstat64'].forEach(function (name) {
        var address = Module.findExportByName(null, name);
        if (address === null) {
            return;
        }
        Interceptor.attach(address, {
            onEnter: function (args) {
                this.path = null;
                try {
                    this.path = args[0].readCString();
                } catch (e) {}
            },
            onLeave: function (retval) {
                if (isFridaPath(this.path)) {
                    retval.replace(ptr(-1));
                    noteHidden('native 隐藏路径', this.path);
                }
            }
        });
    });

    ['fopen', 'fopen64'].forEach(function (name) {
        var address = Module.findExportByName(null, name);
        if (address === null) {
            return;
        }
        Interceptor.attach(address, {
            onEnter: function (args) {
                this.path = null;
                try {
                    this.path = args[0].readCString();
                } catch (e) {}
            },
            onLeave: function (retval) {
                if (isFridaPath(this.path)) {
                    retval.replace(ptr(0));
                    noteHidden('native 隐藏文件', this.path);
                }
            }
        });
    });

    [['readlink', 0, 1], ['readlinkat', 1, 2]].forEach(function (target) {
        var address = Module.findExportByName(null, target[0]);
        if (address === null) {
            return;
        }
        Interceptor.attach(address, {
            onEnter: function (args) {
                this.buf = args[target[2]];
            },
            onLeave: function (retval) {
                var n = retval.toInt32();
                if (n <= 0 || !this.buf) {
                    return;
                }
                try {
                    var original = this.buf.readCString(n);
                    var sanitized = sanitizeText(original, null);
                    if (sanitized !== original) {
                        writeSanitized(this.buf, sanitized);
                    }
                } catch (e) {}
            }
        });
    });
}

function hookConnect() {
    var address = Module.findExportByName(null, 'connect');
    if (address === null) {
        return;
    }
    Interceptor.attach(address, {
        onEnter: function (args) {
            this.blocked = false;
            try {
                var sockaddr = args[1];
                var family = sockaddr.readU16();
                if (family === 2 || family === 10) { // AF_INET / AF_INET6
                    var port = (sockaddr.add(2).readU8() << 8) | sockaddr.add(3).readU8();
                    if (port === 27042 || port === 27043) {
                        this.blocked = true;
                    }
                }
            } catch (e) {}
        },
        onLeave: function (retval) {
            if (this.blocked) {
                retval.replace(-1);
                try {
                    var errnoAddress = Module.findExportByName(null, '__errno') ||
                        Module.findExportByName(null, '__errno_location');
                    if (errnoAddress !== null) {
                        new NativeFunction(errnoAddress, 'pointer', [])().writeInt(111); // ECONNREFUSED
                    }
                } catch (e) {}
                log('拦截 Frida 端口连接', 'debug');
            }
        }
    });
}

function hookDlIterate() {
    var address = Module.findExportByName(null, 'dl_iterate_phdr');
    if (address === null) {
        return;
    }
    var nameOffset = Process.pointerSize === 8 ? 8 : 4;
    Interceptor.attach(address, {
        onEnter: function (args) {
            this.original = args[0];
            if (this.original.isNull()) {
                return;
            }
            try {
                this.wrapped = new NativeCallback(function (info, size, data) {
                    try {
                        var namePtr = info.add(nameOffset).readPointer();
                        var name = namePtr.isNull() ? '' : namePtr.readCString();
                        if (/(frida|libgum|gum-js-loop|linjector)/i.test(name)) {
                            return 0;
                        }
                    } catch (e) {}
                    try {
                        var callback = new NativeFunction(this.original, 'int', ['pointer', 'size_t', 'pointer']);
                        return callback(info, size, data);
                    } catch (e) {
                        return 1;
                    }
                }.bind(this), 'int', ['pointer', 'size_t', 'pointer']);
                args[0] = this.wrapped;
            } catch (e) {
                log('跳过 dl_iterate_phdr 回调替换: ' + e, 'debug');
            }
        }
    });
}

function hookThreadNames() {
    var getname = Module.findExportByName(null, 'pthread_getname_np');
    if (getname !== null) {
        Interceptor.attach(getname, {
            onEnter: function (args) {
                this.buf = args[1];
            },
            onLeave: function (retval) {
                if (retval.toInt32() !== 0 || !this.buf) {
                    return;
                }
                try {
                    var original = this.buf.readCString();
                    var sanitized = sanitizeText(original, null);
                    if (sanitized !== original) {
                        writeSanitized(this.buf, sanitized);
                    }
                } catch (e) {}
            }
        });
    }

    var prctl = Module.findExportByName(null, 'prctl');
    if (prctl !== null) {
        Interceptor.attach(prctl, {
            onEnter: function (args) {
                this.nameBuf = null;
                try {
                    if (args[0].toInt32() === 16) { // PR_GET_NAME
                        this.nameBuf = args[1];
                    }
                } catch (e) {}
            },
            onLeave: function (retval) {
                if (!this.nameBuf) {
                    return;
                }
                try {
                    var original = this.nameBuf.readCString();
                    var sanitized = sanitizeText(original, null);
                    if (sanitized !== original) {
                        writeSanitized(this.nameBuf, sanitized);
                    }
                } catch (e) {}
            }
        });
    }
}

function hookPtrace() {
    var address = Module.findExportByName(null, 'ptrace');
    if (address === null) {
        return;
    }
    Interceptor.attach(address, {
        onEnter: function (args) {
            try {
                this.request = args[0].toInt32();
            } catch (e) {
                this.request = -1;
            }
        },
        onLeave: function (retval) {
            if (this.request === 0) { // PTRACE_TRACEME
                retval.replace(0);
            }
        }
    });
}

function hookNative() {
    hookNativeFiles();
    hookThreadNames();
    hookPtrace();
    guarded('native Frida 端口连接', hookConnect);
    guarded('native dl_iterate_phdr 模块过滤', hookDlIterate);
    log('native /proc、线程名与 ptrace 检查已处理', 'debug');
}

function hookJavaDebug() {
    var Debug = Java.use('android.os.Debug');
    try {
        Debug.isDebuggerConnected.implementation = function () {
            return false;
        };
    } catch (e) {
        log('跳过 Debug.isDebuggerConnected: ' + e, 'debug');
    }
    try {
        Debug.waitForDebugger.implementation = function () {};
    } catch (e) {
        log('跳过 Debug.waitForDebugger: ' + e, 'debug');
    }

    var System = Java.use('java.lang.System');
    var getProperty = System.getProperty.overload('java.lang.String');
    getProperty.implementation = function (key) {
        var name = String(key);
        if (name === 'java.vm.debug' || name === 'debug') {
            return 'false';
        }
        return getProperty.call(this, key);
    };
}

function hookJavaFiles(File) {
    ['exists', 'isFile', 'isDirectory', 'canRead', 'canExecute'].forEach(function (name) {
        try {
            File[name].overloads.forEach(function (overload) {
                overload.implementation = function () {
                    var path = pathOf(this);
                    if (isFridaPath(path)) {
                        noteHidden('Java 隐藏路径', path);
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
            return isFridaPath(path) ? 0 : length.call(this);
        };
    } catch (e) {
        log('跳过 File.length: ' + e, 'debug');
    }

    try {
        var list = File.list.overload();
        list.implementation = function () {
            var names = list.call(this);
            if (!names) {
                return names;
            }
            var kept = [];
            for (var i = 0; i < names.length; i++) {
                if (!isFridaPath('/' + String(names[i]))) {
                    kept.push(names[i]);
                }
            }
            return Java.array('java.lang.String', kept);
        };
    } catch (e) {
        log('跳过 File.list: ' + e, 'debug');
    }

    try {
        var listFiles = File.listFiles.overload();
        listFiles.implementation = function () {
            var files = listFiles.call(this);
            if (!files) {
                return files;
            }
            var kept = [];
            for (var i = 0; i < files.length; i++) {
                if (!isFridaPath(pathOf(files[i]))) {
                    kept.push(files[i]);
                }
            }
            return Java.array('java.io.File', kept);
        };
    } catch (e) {
        log('跳过 File.listFiles: ' + e, 'debug');
    }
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

function hookJavaPackages() {
    var PM = Java.use('android.content.pm.PackageManager');
    var NameNotFound = Java.use('android.content.pm.PackageManager$NameNotFoundException');

    ['getPackageInfo', 'getApplicationInfo'].forEach(function (name) {
        PM[name].overloads.forEach(function (overload) {
            overload.implementation = function () {
                var packageName = String(arguments[0]);
                if (FRIDA_PACKAGE.test(packageName)) {
                    noteHidden('Java 隐藏包查询', packageName);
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
                            if (FRIDA_PACKAGE.test(packageName)) {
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

    try {
        var ActivityManager = Java.use('android.app.ActivityManager');
        var running = ActivityManager.getRunningAppProcesses.overload();
        running.implementation = function () {
            var list = running.call(this);
            if (!list) {
                return list;
            }
            try {
                for (var i = list.size() - 1; i >= 0; i--) {
                    var process = list.get(i);
                    if (FRIDA_PACKAGE.test(String(process.processName.value))) {
                        list.remove(i);
                    }
                }
            } catch (e) {
                log('过滤 getRunningAppProcesses 失败: ' + e, 'debug');
            }
            return list;
        };
    } catch (e) {
        log('跳过 ActivityManager.getRunningAppProcesses: ' + e, 'debug');
    }
}

function hookJavaEnvironment() {
    try {
        var SystemProperties = Java.use('android.os.SystemProperties');
        var get = SystemProperties.get.overload('java.lang.String');
        get.implementation = function (key) {
            var name = String(key);
            if (name === 'ro.debuggable') {
                return '0';
            }
            if (name === 'ro.secure' || name === 'ro.adb.secure') {
                return '1';
            }
            if (name === 'service.adb.root') {
                return '0';
            }
            return get.call(this, key);
        };
    } catch (e) {
        log('跳过 SystemProperties.get: ' + e, 'debug');
    }

    try {
        var Thread = Java.use('java.lang.Thread');
        var getName = Thread.getName.overload();
        getName.implementation = function () {
            var name = String(getName.call(this));
            if (/(frida|gum-js-loop|linjector)/i.test(name)) {
                return 'pool-1-thread';
            }
            return name;
        };
    } catch (e) {
        log('跳过 Thread.getName: ' + e, 'debug');
    }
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

function describeList(list) {
    var parts = [];
    try {
        for (var i = 0; i < list.size(); i++) {
            parts.push(String(list.get(i)));
        }
    } catch (e) {}
    return parts.join(' ');
}

var PS_COMMAND = /(^|[\s\/\[])(ps|top)(?:\s|$|,|\])/i;
var LS_COMMAND = /(^|[\s\/\[])(ls|find|tree)(?:\s|$|,|\])/i;
var NET_COMMAND = /(^|[\s\/\[])(netstat|ss|lsof)(?:\s|$|,|\])|(^|[\s\/])\/proc\/(?:self|thread-self|\d+)\/net\/(?:tcp|tcp6|unix)|(^|[\s\/])\/proc\/net\/(?:tcp|tcp6|unix)/i;
var MAP_COMMAND = /(^|[\s\/])\/proc\/(?:self|\d+)\/(?:maps|smaps|smaps_rollup|status|cmdline|comm|task\/[^/]+\/(?:comm|status))/i;
var FILTER_TERMS = '-e frida -e libgum -e gum-js-loop -e linjector -e frida-server -e 27042 -e 27043 -e 69A2 -e 69A3';

// Run process/net/proc probes through a grep filter, so the target still
// sees ordinary output but not frida markers or its ports.  Other frida
// probes get an empty shell instead of a real result.
function filteredProcess(Runtime, command) {
    var shellCommand = 'exit 0';
    if (PS_COMMAND.test(command) || LS_COMMAND.test(command) || NET_COMMAND.test(command)) {
        shellCommand = command + ' 2>/dev/null | /system/bin/grep -vi ' + FILTER_TERMS + ' || true';
    } else if (MAP_COMMAND.test(command)) {
        shellCommand = command + ' 2>/dev/null | /system/bin/grep -vi -e frida -e gum-js-loop -e linjector -e TracerPid || true';
    }
    inFakeProcess = true;
    try {
        return Runtime.getRuntime().exec(Java.array('java.lang.String', ['/system/bin/sh', '-c', shellCommand]));
    } finally {
        inFakeProcess = false;
    }
}

function hookJavaRuntime() {
    var Runtime = Java.use('java.lang.Runtime');
    Runtime.exec.overloads.forEach(function (overload) {
        overload.implementation = function () {
            if (inFakeProcess) {
                return overload.call(this, ...arguments);
            }
            var command = describeCommand(arguments[0]);
            if (FRIDA_COMMAND.test(command) || PS_COMMAND.test(command) ||
                    LS_COMMAND.test(command) || NET_COMMAND.test(command) || MAP_COMMAND.test(command)) {
                noteHidden('Java 过滤进程/命令', command);
                return filteredProcess(Runtime, command);
            }
            return overload.call(this, ...arguments);
        };
    });

    var ProcessBuilder = Java.use('java.lang.ProcessBuilder');
    ProcessBuilder.start.overloads.forEach(function (overload) {
        overload.implementation = function () {
            if (inFakeProcess) {
                return overload.call(this, ...arguments);
            }
            var command = '';
            try {
                command = describeList(this.command());
            } catch (e) {}
            if (FRIDA_COMMAND.test(command) || PS_COMMAND.test(command) ||
                    LS_COMMAND.test(command) || NET_COMMAND.test(command) || MAP_COMMAND.test(command)) {
                noteHidden('Java 过滤 ProcessBuilder', command);
                return filteredProcess(Runtime, command);
            }
            return overload.call(this, ...arguments);
        };
    });
}

function hookJava() {
    Java.perform(function () {
        guarded('Java 调试/属性', hookJavaDebug);
        guarded('Java File frida 路径', function () {
            hookJavaFiles(Java.use('java.io.File'));
        });
        guarded('Java 包/进程列表', hookJavaPackages);
        guarded('Java 环境/线程名', hookJavaEnvironment);
        guarded('Java Runtime.exec / ProcessBuilder', hookJavaRuntime);
    });
}

hookNative();
hookJava();
log('Frida 检测绕过已加载；不覆盖内核隐藏、服务端完整性判定或直接 syscall', 'info');
