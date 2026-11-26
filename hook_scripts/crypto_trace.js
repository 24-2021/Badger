/**
 * Badger — crypto API tracer
 *
 * Logs symmetric/asymmetric operations, digests, MACs and Base64 calls.
 * Values are truncated so large payloads do not flood the console.
 */
'use strict';

var TAG = 'Crypto';
var MAX_BYTES = 96;
var MAX_EVENTS = 4000;
var events = 0;
var limited = false;

function log(msg, level) {
    if (events >= MAX_EVENTS) {
        if (!limited) {
            limited = true;
            send({type: 'log', level: 'warning', tag: TAG, msg: '事件数量达到上限，后续加密事件已停止记录'});
        }
        return;
    }
    events++;
    send({type: 'log', level: level || 'info', tag: TAG, msg: String(msg)});
}

function hexPreview(bytes, max) {
    if (bytes === null || bytes === undefined) {
        return '<null>';
    }
    var limit = Math.min(Number(bytes.length), max || MAX_BYTES);
    var out = '';
    for (var i = 0; i < limit; i++) {
        var value = (bytes[i] & 0xff).toString(16);
        out += (value.length < 2 ? '0' : '') + value;
        if (i + 1 < limit) {
            out += ' ';
        }
    }
    if (Number(bytes.length) > limit) {
        out += ' ... (' + bytes.length + ' bytes)';
    }
    return out || '<empty>';
}

function hookAll(className, methodName, label, handler) {
    try {
        var cls = Java.use(className);
        var overloads = cls[methodName].overloads;
        overloads.forEach(function (overload) {
            overload.implementation = function () {
                var args = Array.prototype.slice.call(arguments);
                var result;
                try {
                    result = overload.call(this, ...args);
                } catch (error) {
                    try {
                        handler(this, args, undefined, error);
                    } catch (ignored) {}
                    throw error;
                }
                try {
                    handler(this, args, result, null);
                } catch (ignored) {}
                return result;
            };
        });
        log('已挂载: ' + label, 'debug');
    } catch (e) {
        log('跳过 ' + label + ': ' + e, 'debug');
    }
}

function hookConstructor(className, label, handler) {
    try {
        var cls = Java.use(className);
        cls.$init.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var args = Array.prototype.slice.call(arguments);
                var result = overload.apply(this, arguments);
                try {
                    handler(args);
                } catch (ignored) {}
                return result;
            };
        });
        log('已挂载: ' + label, 'debug');
    } catch (e) {
        log('跳过 ' + label + ': ' + e, 'debug');
    }
}

Java.perform(function () {
    hookConstructor('javax.crypto.spec.SecretKeySpec', 'SecretKeySpec', function (args) {
        log('SecretKeySpec alg=' + String(args[1] || '') +
            ' key=' + hexPreview(args[0], 48), 'warning');
    });

    hookConstructor('javax.crypto.spec.IvParameterSpec', 'IvParameterSpec', function (args) {
        log('IvParameterSpec iv=' + hexPreview(args[0], 32), 'warning');
    });

    hookAll('javax.crypto.Cipher', 'doFinal', 'Cipher.doFinal', function (cipher, args, result) {
        var algorithm = '<unknown>';
        try {
            algorithm = String(cipher.getAlgorithm());
        } catch (e) {}
        var input = args.length > 0 ? hexPreview(args[0]) : '<none>';
        log('doFinal ' + algorithm + ' input=' + input + ' output=' + hexPreview(result), 'info');
    });

    hookAll('javax.crypto.Cipher', 'init', 'Cipher.init', function (cipher, args) {
        var algorithm = '<unknown>';
        var keyInfo = '';
        try {
            algorithm = String(cipher.getAlgorithm());
        } catch (e) {}
        try {
            if (args[1] && args[1].getAlgorithm) {
                keyInfo = ' keyAlg=' + args[1].getAlgorithm() + ' key=' + hexPreview(args[1].getEncoded(), 48);
            }
        } catch (e) {}
        log('init ' + algorithm + ' mode=' + args[0] + keyInfo, 'debug');
    });

    hookAll('java.security.MessageDigest', 'digest', 'MessageDigest.digest', function (digest, args, result) {
        var algorithm = '<unknown>';
        try {
            algorithm = String(digest.getAlgorithm());
        } catch (e) {}
        var input = args.length > 0 ? hexPreview(args[0]) : '<none>';
        log('digest ' + algorithm + ' input=' + input + ' output=' + hexPreview(result), 'info');
    });

    hookAll('javax.crypto.Mac', 'doFinal', 'Mac.doFinal', function (mac, args, result) {
        var algorithm = '<unknown>';
        try {
            algorithm = String(mac.getAlgorithm());
        } catch (e) {}
        var input = args.length > 0 ? hexPreview(args[0]) : '<none>';
        log('mac ' + algorithm + ' input=' + input + ' output=' + hexPreview(result), 'info');
    });

    hookAll('android.util.Base64', 'encodeToString', 'Base64.encodeToString', function (cls, args, result) {
        log('Base64.encode in=' + hexPreview(args[0], 48) + ' out=' + String(result).slice(0, 160), 'debug');
    });

    hookAll('android.util.Base64', 'encode', 'Base64.encode', function (cls, args, result) {
        log('Base64.encode bytes in=' + hexPreview(args[0], 48) +
            ' out=' + hexPreview(result, 160), 'debug');
    });

    hookAll('android.util.Base64', 'decode', 'Base64.decode', function (cls, args, result) {
        log('Base64.decode in=' + String(args[0]).slice(0, 160) + ' out=' + hexPreview(result, 48), 'debug');
    });

    hookAll('java.util.Base64$Encoder', 'encodeToString', 'java.util.Base64.encodeToString', function (cls, args, result) {
        log('Base64.encode in=' + hexPreview(args[0], 48) + ' out=' + String(result).slice(0, 160), 'debug');
    });

    hookAll('java.util.Base64$Decoder', 'decode', 'java.util.Base64.decode', function (cls, args, result) {
        log('Base64.decode out=' + hexPreview(result, 48), 'debug');
    });
});
