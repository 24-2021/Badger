/**
 * app-kai — native TLS plaintext dump
 *
 * Hooks OpenSSL/BoringSSL SSL_read / SSL_write.  Works for apps that link
 * their own libssl (Flutter, Cronet, native SDKs); Java TLS stacks are not
 * affected.  Bodies are capped at 2 KiB per event.
 */
'use strict';

var TAG = 'SSL*';
var MAX_DUMP = 2048;
var events = 0;

function log(msg, level) {
    send({type: 'log', level: level || 'info', tag: TAG, msg: String(msg)});
}

function printable(text) {
    var sample = text.slice(0, 256);
    var good = 0;
    for (var i = 0; i < sample.length; i++) {
        var code = sample.charCodeAt(i);
        if (code === 9 || code === 10 || code === 13 || (code >= 32 && code < 127)) {
            good++;
        }
    }
    return sample.length === 0 || good / sample.length > 0.85;
}

function dump(direction, pointer, length) {
    if (!pointer || length <= 0 || events++ > 2000) {
        return;
    }
    var size = Math.min(length, MAX_DUMP);
    var text = '';
    try {
        text = pointer.readUtf8(size);
    } catch (e) {
        text = '';
    }
    if (!text || !printable(text)) {
        try {
            var bytes = new Uint8Array(pointer.readByteArray(size));
            var hex = '';
            for (var i = 0; i < bytes.length && i < 128; i++) {
                var value = bytes[i].toString(16);
                hex += (value.length < 2 ? '0' : '') + value + ' ';
            }
            text = '<binary> ' + hex + (bytes.length > 128 ? '...' : '');
        } catch (e) {
            text = '<unreadable>';
        }
    }
    var suffix = length > size ? ' (' + length + ' bytes, truncated)' : ' (' + length + ' bytes)';
    log(direction + suffix + '\n' + text, 'info');
}

function attach(name, handlers) {
    var address = Module.findExportByName(null, name);
    if (address === null) {
        return false;
    }
    Interceptor.attach(address, handlers);
    log('已挂载: ' + name, 'debug');
    return true;
}

function sizeT(pointer) {
    return Process.pointerSize === 8 ? pointer.readU64().toNumber() : pointer.readU32();
}

attach('SSL_write', {
    onEnter: function (args) {
        dump('>>>', args[1], Number(args[2]));
    }
});

attach('SSL_read', {
    onEnter: function (args) {
        this.buf = args[1];
    },
    onLeave: function (retval) {
        dump('<<<', this.buf, retval.toInt32());
    }
});

attach('SSL_write_ex', {
    onEnter: function (args) {
        this.buf = args[1];
        this.written = args[3];
    },
    onLeave: function (retval) {
        if (retval.toInt32() !== 1) {
            return;
        }
        dump('>>>', this.buf, sizeT(this.written));
    }
});

attach('SSL_read_ex', {
    onEnter: function (args) {
        this.buf = args[1];
        this.written = args[3];
    },
    onLeave: function (retval) {
        if (retval.toInt32() !== 1) {
            return;
        }
        dump('<<<', this.buf, sizeT(this.written));
    }
});
