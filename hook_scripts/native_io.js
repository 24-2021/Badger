/**
 * Badger — native file / socket tracer
 *
 * Hooks libc at the native boundary.  File logs are filtered to paths that
 * usually carry credentials or application data; socket connects are logged
 * for IPv4/IPv6 so hard-coded endpoints become visible.
 */
'use strict';

var TAG = 'Native';
var MAX_EVENTS = 4000;
var events = 0;
var FILE_RE = /(shared_prefs|\/databases\/|\/files\/|\.db($|-)|\.xml$|\.json$|\.properties$|token|secret|credential|cookie|keystore)/i;

function log(msg, level) {
    if (events++ > MAX_EVENTS) {
        if (events === MAX_EVENTS + 1) {
            send({type: 'log', level: 'warning', tag: TAG, msg: '事件数量达到上限，后续事件已停止记录'});
        }
        return;
    }
    send({type: 'log', level: level || 'info', tag: TAG, msg: String(msg)});
}

function ntohs(value) {
    return ((value & 0xff) << 8) | ((value >> 8) & 0xff);
}

function ipv4(sockaddr) {
    try {
        var bytes = new Uint8Array(sockaddr.add(4).readByteArray(4));
        return bytes[0] + '.' + bytes[1] + '.' + bytes[2] + '.' + bytes[3];
    } catch (e) {
        return '?';
    }
}

function ipv6(sockaddr) {
    try {
        var bytes = new Uint8Array(sockaddr.add(8).readByteArray(16));
        var groups = [];
        for (var i = 0; i < 16; i += 2) {
            groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
        }
        return groups.join(':');
    } catch (e) {
        return '?';
    }
}

function attachExport(name, callbacks) {
    var address = Module.findExportByName(null, name);
    if (address === null) {
        return false;
    }
    Interceptor.attach(address, callbacks);
    return true;
}

function hookOpen(name, pathIndex) {
    return attachExport(name, {
        onEnter: function (args) {
            try {
                var path = args[pathIndex].readCString();
                if (path && FILE_RE.test(path)) {
                    log(name + '(' + path + ')', 'debug');
                }
            } catch (e) {}
        }
    });
}

if (hookOpen('open', 0)) { log('已挂载: open', 'debug'); }
if (hookOpen('open64', 0)) { log('已挂载: open64', 'debug'); }
if (hookOpen('openat', 1)) { log('已挂载: openat', 'debug'); }
if (hookOpen('openat64', 1)) { log('已挂载: openat64', 'debug'); }
if (hookOpen('fopen', 0)) { log('已挂载: fopen', 'debug'); }
if (hookOpen('fopen64', 0)) { log('已挂载: fopen64', 'debug'); }

function hookConnect(name, addressIndex) {
    var ok = attachExport(name, {
        onEnter: function (args) {
            try {
                var sockaddr = args[addressIndex];
                var family = sockaddr.readU16();
                if (family === 2) {
                    var port = ntohs(sockaddr.add(2).readU16());
                    log('connect ' + ipv4(sockaddr) + ':' + port, 'info');
                } else if (family === 10) {
                    var port6 = ntohs(sockaddr.add(2).readU16());
                    log('connect [' + ipv6(sockaddr) + ']:' + port6, 'info');
                }
            } catch (e) {}
        }
    });
    if (ok) {
        log('已挂载: ' + name, 'debug');
    }
}

hookConnect('connect', 1);
hookConnect('sendto', 4);

log('native trace 已启动', 'info');
