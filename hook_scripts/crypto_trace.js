/**
 * Badger — crypto API tracer
 *
 * Emits structured `type: "crypto"` events so the GUI can reuse the exact
 * key, IV, AAD and ciphertext in its decrypt dialog. Also prints concise
 * console lines for quick triage. Hex only: never call Base64 helpers from
 * inside hooks, otherwise the Base64 hooks recurse.
 *
 * Authorized testing only.
 */
'use strict';

var TAG = 'Crypto';
var MAX_KEY_BYTES = 4096;
var MAX_IV_BYTES = 512;
var MAX_DATA_BYTES = 4096;
var MAX_EVENTS = 2000;
var MAX_LOGS = 2000;
var cryptoEvents = 0;
var logEvents = 0;
var cipherStates = {};
var digestStates = {};
var macStates = {};
var signatureStates = {};

function log(msg, level) {
    if (logEvents >= MAX_LOGS) {
        return;
    }
    logEvents++;
    try {
        send({type: 'log', level: level || 'info', tag: TAG, msg: String(msg)});
    } catch (ignored) {}
}

function hex(bytes, max) {
    if (bytes === null || bytes === undefined) {
        return '';
    }
    try {
        var length = Number(bytes.length);
        if (!isFinite(length)) {
            return '';
        }
        var limit = Math.min(length, max || MAX_KEY_BYTES);
        var out = '';
        for (var i = 0; i < limit; i++) {
            var value = bytes[i];
            if (typeof value !== 'number') {
                try {
                    value = value.intValue();
                } catch (ignored) {
                    value = 0;
                }
            }
            var part = (value & 0xff).toString(16);
            out += (part.length < 2 ? '0' : '') + part;
        }
        return out;
    } catch (error) {
        return '';
    }
}

function preview(bytes, max) {
    var value = hex(bytes, max || 48);
    if (!value) {
        return '<empty>';
    }
    return value.slice(0, (max || 48) * 3);
}

function lenOf(bytes) {
    if (bytes === null || bytes === undefined) {
        return 0;
    }
    try {
        return Number(bytes.length) || 0;
    } catch (ignored) {
        return 0;
    }
}

function objectId(value, fallback) {
    try {
        return String(value.hashCode());
    } catch (ignored) {
        return fallback || '?';
    }
}

function splitAlgorithm(value) {
    var parts = String(value || '').split('/');
    return {
        algorithm: parts[0] || '',
        mode: parts[1] || '',
        padding: parts[2] || ''
    };
}

function opmodeName(value) {
    var names = {1: 'ENCRYPT', 2: 'DECRYPT', 3: 'WRAP', 4: 'UNWRAP'};
    return names[Number(value)] || String(value || '');
}

function sendCrypto(event) {
    if (cryptoEvents >= MAX_EVENTS) {
        if (cryptoEvents === MAX_EVENTS) {
            cryptoEvents++;
            try {
                send({
                    type: 'log',
                    level: 'warning',
                    tag: TAG,
                    msg: 'crypto 事件达到上限，后续事件已停止记录'
                });
            } catch (ignored) {}
        }
        return;
    }
    cryptoEvents++;
    event.type = 'crypto';
    event.time = new Date().toISOString();
    try {
        event.thread = Process.getCurrentThreadId();
    } catch (ignored) {}
    try {
        send(event);
    } catch (error) {
        log('发送 crypto 事件失败: ' + error, 'debug');
    }
}

function keyInfo(key) {
    var info = {key_hex: '', key_len: 0, key_alg: ''};
    if (!key) {
        return info;
    }
    try {
        info.key_alg = String(key.getAlgorithm() || '');
    } catch (ignored) {}
    try {
        var encoded = key.getEncoded();
        info.key_hex = hex(encoded, MAX_KEY_BYTES);
        info.key_len = lenOf(encoded);
    } catch (ignored) {}
    return info;
}

function readSpec(state, spec) {
    if (!spec) {
        return;
    }
    var cls = '';
    try {
        cls = String(spec.getClass().getName());
    } catch (ignored) {
        return;
    }
    try {
        if (cls.indexOf('GCMParameterSpec') >= 0) {
            state.iv_hex = hex(spec.getIV(), MAX_IV_BYTES);
            state.iv_len = lenOf(spec.getIV());
            state.tag_len = Number(spec.getTLen()) || 0;
        } else if (cls.indexOf('IvParameterSpec') >= 0) {
            state.iv_hex = hex(spec.getIV(), MAX_IV_BYTES);
            state.iv_len = lenOf(spec.getIV());
        } else if (cls.indexOf('OAEPParameterSpec') >= 0) {
            state.oaep_digest = String(spec.getDigestAlgorithm() || '');
            state.oaep_mgf = String(spec.getMGFAlgorithm() || '');
        }
    } catch (ignored) {}
}

function cipherState(cipher) {
    var id = objectId(cipher, 'cipher');
    if (!cipherStates[id]) {
        cipherStates[id] = {
            cipher_id: id,
            algorithm: '',
            algorithm_name: '',
            mode: '',
            padding: '',
            opmode: '',
            key_hex: '',
            key_len: 0,
            key_alg: '',
            iv_hex: '',
            iv_len: 0,
            tag_len: 0,
            tag_hex: '',
            aad_hex: '',
            aad_len: 0
        };
    }
    return cipherStates[id];
}

function digestState(digest) {
    var id = objectId(digest, 'digest');
    if (!digestStates[id]) {
        digestStates[id] = {id: id, algorithm: '', input_hex: '', input_len: 0, truncated: false};
    }
    return digestStates[id];
}

function macState(mac) {
    var id = objectId(mac, 'mac');
    if (!macStates[id]) {
        macStates[id] = {
            id: id,
            algorithm: '',
            key_hex: '',
            key_len: 0,
            input_hex: '',
            input_len: 0,
            truncated: false
        };
    }
    return macStates[id];
}

function signatureState(signature) {
    var id = objectId(signature, 'signature');
    if (!signatureStates[id]) {
        signatureStates[id] = {
            id: id,
            algorithm: '',
            key_hex: '',
            key_len: 0,
            input_hex: '',
            input_len: 0,
            truncated: false
        };
    }
    return signatureStates[id];
}

function appendHex(state, field, value, max) {
    try {
        var bytes = value;
        var length = lenOf(bytes);
        if (!length) {
            return;
        }
        state[field + '_len'] = (state[field + '_len'] || 0) + length;
        if (state.truncated) {
            return;
        }
        var chunk = hex(bytes, max || MAX_DATA_BYTES);
        if (!chunk) {
            return;
        }
        var existing = state[field + '_hex'] || '';
        if (existing.length >= (max || MAX_DATA_BYTES) * 2) {
            state.truncated = true;
            return;
        }
        state[field + '_hex'] = existing + chunk;
    } catch (ignored) {}
}

function firstBytes(args) {
    for (var i = 0; i < args.length; i++) {
        var value = args[i];
        if (value === null || value === undefined) {
            continue;
        }
        try {
            var length = Number(value.length);
            if (isFinite(length)) {
                return value;
            }
        } catch (ignored) {}
    }
    return null;
}

function hookAll(className, methodName, label, handler) {
    try {
        var cls = Java.use(className);
        var methods = cls[methodName];
        if (!methods) {
            return;
        }
        var overloads = methods.overloads;
        overloads.forEach(function (overload) {
            overload.implementation = function () {
                var args = Array.prototype.slice.call(arguments);
                var result;
                var failure = null;
                try {
                    result = overload.apply(this, arguments);
                } catch (error) {
                    failure = error;
                }
                try {
                    handler(this, args, result, failure);
                } catch (ignored) {}
                if (failure) {
                    throw failure;
                }
                return result;
            };
        });
        log('已挂载: ' + label, 'debug');
    } catch (error) {
        log('跳过 ' + label + ': ' + error, 'debug');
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
                    handler(this, args);
                } catch (ignored) {}
                return result;
            };
        });
        log('已挂载: ' + label, 'debug');
    } catch (error) {
        log('跳过 ' + label + ': ' + error, 'debug');
    }
}

Java.perform(function () {
    hookConstructor('javax.crypto.spec.SecretKeySpec', 'SecretKeySpec', function (self, args) {
        var algorithm = String(args[1] || '');
        var encoded = args[0];
        sendCrypto({
            op: 'SecretKeySpec',
            algorithm: algorithm,
            source: 'javax.crypto.spec.SecretKeySpec',
            key_hex: hex(encoded, MAX_KEY_BYTES),
            key_len: lenOf(encoded),
            key_alg: algorithm
        });
        log('SecretKeySpec alg=' + algorithm + ' key=' + preview(encoded, 32), 'warning');
    });

    hookConstructor('javax.crypto.spec.IvParameterSpec', 'IvParameterSpec', function (self, args) {
        var iv = args[0];
        sendCrypto({
            op: 'IvParameterSpec',
            source: 'javax.crypto.spec.IvParameterSpec',
            iv_hex: hex(iv, MAX_IV_BYTES),
            iv_len: lenOf(iv)
        });
        log('IvParameterSpec iv=' + preview(iv, 32), 'warning');
    });

    hookConstructor('javax.crypto.spec.GCMParameterSpec', 'GCMParameterSpec', function (self, args) {
        var tagLen = Number(args[0]) || 0;
        var iv = args[1];
        sendCrypto({
            op: 'GCMParameterSpec',
            source: 'javax.crypto.spec.GCMParameterSpec',
            iv_hex: hex(iv, MAX_IV_BYTES),
            iv_len: lenOf(iv),
            tag_len: tagLen
        });
    });

    hookConstructor('javax.crypto.spec.OAEPParameterSpec', 'OAEPParameterSpec', function (self, args) {
        sendCrypto({
            op: 'OAEPParameterSpec',
            source: 'javax.crypto.spec.OAEPParameterSpec',
            oaep_digest: String(args[0] || ''),
            oaep_mgf: String(args[1] || '')
        });
    });

    hookConstructor('javax.crypto.spec.PBEKeySpec', 'PBEKeySpec', function (self, args) {
        var password = args[0];
        var salt = args[1];
        sendCrypto({
            op: 'PBEKeySpec',
            source: 'javax.crypto.spec.PBEKeySpec',
            password_len: lenOf(password),
            salt_hex: hex(salt, MAX_IV_BYTES),
            salt_len: lenOf(salt),
            iterations: Number(args[2]) || 0,
            key_len_bits: Number(args[3]) || 0
        });
    });

    hookAll('javax.crypto.Cipher', 'init', 'Cipher.init', function (cipher, args, result, failure) {
        var state = cipherState(cipher);
        try {
            state.algorithm = String(cipher.getAlgorithm() || '');
        } catch (ignored) {}
        var parsed = splitAlgorithm(state.algorithm);
        state.algorithm_name = parsed.algorithm;
        state.mode = parsed.mode;
        state.padding = parsed.padding;
        state.opmode = opmodeName(args[0]);
        var key = keyInfo(args[1]);
        state.key_hex = key.key_hex;
        state.key_len = key.key_len;
        state.key_alg = key.key_alg;
        readSpec(state, args[2]);
        if (!state.iv_hex) {
            try {
                state.iv_hex = hex(cipher.getIV(), MAX_IV_BYTES);
                state.iv_len = state.iv_hex.length / 2;
            } catch (ignored) {}
        }
        sendCrypto({
            op: 'Cipher.init',
            source: 'javax.crypto.Cipher',
            cipher_id: state.cipher_id,
            algorithm: state.algorithm,
            mode: state.mode,
            padding: state.padding,
            opmode: state.opmode,
            key_hex: state.key_hex,
            key_len: state.key_len,
            key_alg: state.key_alg,
            iv_hex: state.iv_hex,
            iv_len: state.iv_len,
            tag_len: state.tag_len,
            error: failure ? String(failure) : ''
        });
        log(
            'init ' + state.algorithm + ' ' + state.opmode +
            ' key=' + preview(args[1] && args[1].getEncoded ? args[1].getEncoded() : null, 24) +
            ' iv=' + (state.iv_hex ? state.iv_hex.slice(0, 48) : '-'),
            'debug'
        );
    });

    hookAll('javax.crypto.Cipher', 'update', 'Cipher.update', function (cipher, args, result) {
        var state = cipherState(cipher);
        var input = firstBytes(args);
        var inputHex = hex(input, MAX_DATA_BYTES);
        var outputHex = hex(result, MAX_DATA_BYTES);
        sendCrypto({
            op: 'Cipher.update',
            source: 'javax.crypto.Cipher',
            cipher_id: state.cipher_id,
            algorithm: state.algorithm,
            mode: state.mode,
            padding: state.padding,
            opmode: state.opmode,
            key_hex: state.key_hex,
            key_len: state.key_len,
            iv_hex: state.iv_hex,
            iv_len: state.iv_len,
            input_hex: inputHex,
            input_len: lenOf(input),
            output_hex: outputHex,
            output_len: lenOf(result)
        });
    });

    hookAll('javax.crypto.Cipher', 'updateAAD', 'Cipher.updateAAD', function (cipher, args) {
        var state = cipherState(cipher);
        var aad = firstBytes(args);
        state.aad_hex = hex(aad, MAX_DATA_BYTES);
        state.aad_len = lenOf(aad);
        sendCrypto({
            op: 'Cipher.updateAAD',
            source: 'javax.crypto.Cipher',
            cipher_id: state.cipher_id,
            algorithm: state.algorithm,
            mode: state.mode,
            padding: state.padding,
            opmode: state.opmode,
            aad_hex: state.aad_hex,
            aad_len: state.aad_len
        });
    });

    hookAll('javax.crypto.Cipher', 'doFinal', 'Cipher.doFinal', function (cipher, args, result, failure) {
        var state = cipherState(cipher);
        var input = firstBytes(args);
        var inputHex = hex(input, MAX_DATA_BYTES);
        var outputHex = hex(result, MAX_DATA_BYTES);
        sendCrypto({
            op: 'Cipher.doFinal',
            source: 'javax.crypto.Cipher',
            cipher_id: state.cipher_id,
            algorithm: state.algorithm,
            mode: state.mode,
            padding: state.padding,
            opmode: state.opmode,
            key_hex: state.key_hex,
            key_len: state.key_len,
            key_alg: state.key_alg,
            iv_hex: state.iv_hex,
            iv_len: state.iv_len,
            tag_len: state.tag_len,
            tag_hex: state.tag_hex,
            aad_hex: state.aad_hex,
            aad_len: state.aad_len,
            input_hex: inputHex,
            input_len: lenOf(input),
            output_hex: outputHex,
            output_len: lenOf(result),
            error: failure ? String(failure) : ''
        });
        log(
            'doFinal ' + state.algorithm + ' ' + state.opmode +
            ' in=' + (inputHex ? inputHex.slice(0, 72) : '-') +
            ' out=' + (outputHex ? outputHex.slice(0, 72) : '-'),
            'info'
        );
    });

    hookAll('javax.crypto.Cipher', 'getTag', 'Cipher.getTag', function (cipher, args, result) {
        var state = cipherState(cipher);
        state.tag_hex = hex(result, 64);
        sendCrypto({
            op: 'Cipher.getTag',
            source: 'javax.crypto.Cipher',
            cipher_id: state.cipher_id,
            algorithm: state.algorithm,
            mode: state.mode,
            padding: state.padding,
            tag_hex: state.tag_hex,
            tag_len: lenOf(result)
        });
    });

    hookAll('java.security.MessageDigest', 'update', 'MessageDigest.update', function (digest, args) {
        var state = digestState(digest);
        try {
            state.algorithm = String(digest.getAlgorithm() || '');
        } catch (ignored) {}
        var input = firstBytes(args);
        appendHex(state, 'input', input, MAX_DATA_BYTES);
        sendCrypto({
            op: 'MessageDigest.update',
            source: 'java.security.MessageDigest',
            algorithm: state.algorithm,
            input_hex: hex(input, MAX_DATA_BYTES),
            input_len: lenOf(input)
        });
    });

    hookAll('java.security.MessageDigest', 'digest', 'MessageDigest.digest', function (digest, args, result) {
        var state = digestState(digest);
        try {
            state.algorithm = String(digest.getAlgorithm() || '');
        } catch (ignored) {}
        var input = firstBytes(args);
        if (input) {
            appendHex(state, 'input', input, MAX_DATA_BYTES);
        }
        sendCrypto({
            op: 'MessageDigest.digest',
            source: 'java.security.MessageDigest',
            algorithm: state.algorithm,
            input_hex: state.input_hex,
            input_len: state.input_len,
            output_hex: hex(result, 64),
            output_len: lenOf(result)
        });
        state.input_hex = '';
        state.input_len = 0;
        state.truncated = false;
    });

    hookAll('javax.crypto.Mac', 'init', 'Mac.init', function (mac, args) {
        var state = macState(mac);
        try {
            state.algorithm = String(mac.getAlgorithm() || '');
        } catch (ignored) {}
        var key = keyInfo(args[0]);
        state.key_hex = key.key_hex;
        state.key_len = key.key_len;
        sendCrypto({
            op: 'Mac.init',
            source: 'javax.crypto.Mac',
            algorithm: state.algorithm,
            key_hex: state.key_hex,
            key_len: state.key_len,
            key_alg: key.key_alg
        });
    });

    hookAll('javax.crypto.Mac', 'update', 'Mac.update', function (mac, args) {
        var state = macState(mac);
        var input = firstBytes(args);
        appendHex(state, 'input', input, MAX_DATA_BYTES);
        sendCrypto({
            op: 'Mac.update',
            source: 'javax.crypto.Mac',
            algorithm: state.algorithm,
            input_hex: hex(input, MAX_DATA_BYTES),
            input_len: lenOf(input)
        });
    });

    hookAll('javax.crypto.Mac', 'doFinal', 'Mac.doFinal', function (mac, args, result) {
        var state = macState(mac);
        var input = firstBytes(args);
        if (input) {
            appendHex(state, 'input', input, MAX_DATA_BYTES);
        }
        sendCrypto({
            op: 'Mac.doFinal',
            source: 'javax.crypto.Mac',
            algorithm: state.algorithm,
            key_hex: state.key_hex,
            key_len: state.key_len,
            input_hex: state.input_hex,
            input_len: state.input_len,
            output_hex: hex(result, 64),
            output_len: lenOf(result)
        });
        state.input_hex = '';
        state.input_len = 0;
        state.truncated = false;
    });

    hookAll('java.security.Signature', 'initSign', 'Signature.initSign', function (signature, args) {
        var state = signatureState(signature);
        try {
            state.algorithm = String(signature.getAlgorithm() || '');
        } catch (ignored) {}
        var key = keyInfo(args[0]);
        state.key_hex = key.key_hex;
        state.key_len = key.key_len;
        sendCrypto({
            op: 'Signature.initSign',
            source: 'java.security.Signature',
            algorithm: state.algorithm,
            key_hex: state.key_hex,
            key_len: state.key_len,
            key_alg: key.key_alg
        });
    });

    hookAll('java.security.Signature', 'initVerify', 'Signature.initVerify', function (signature, args) {
        var state = signatureState(signature);
        try {
            state.algorithm = String(signature.getAlgorithm() || '');
        } catch (ignored) {}
        var key = keyInfo(args[0]);
        state.key_hex = key.key_hex;
        state.key_len = key.key_len;
        sendCrypto({
            op: 'Signature.initVerify',
            source: 'java.security.Signature',
            algorithm: state.algorithm,
            key_hex: state.key_hex,
            key_len: state.key_len,
            key_alg: key.key_alg
        });
    });

    hookAll('java.security.Signature', 'update', 'Signature.update', function (signature, args) {
        var state = signatureState(signature);
        var input = firstBytes(args);
        appendHex(state, 'input', input, MAX_DATA_BYTES);
        sendCrypto({
            op: 'Signature.update',
            source: 'java.security.Signature',
            algorithm: state.algorithm,
            input_hex: hex(input, MAX_DATA_BYTES),
            input_len: lenOf(input)
        });
    });

    hookAll('java.security.Signature', 'sign', 'Signature.sign', function (signature, args, result) {
        var state = signatureState(signature);
        sendCrypto({
            op: 'Signature.sign',
            source: 'java.security.Signature',
            algorithm: state.algorithm,
            key_hex: state.key_hex,
            key_len: state.key_len,
            input_hex: state.input_hex,
            input_len: state.input_len,
            output_hex: hex(result, 128),
            output_len: lenOf(result)
        });
        state.input_hex = '';
        state.input_len = 0;
        state.truncated = false;
    });

    hookAll('java.security.Signature', 'verify', 'Signature.verify', function (signature, args, result) {
        var state = signatureState(signature);
        var value = firstBytes(args);
        sendCrypto({
            op: 'Signature.verify',
            source: 'java.security.Signature',
            algorithm: state.algorithm,
            key_hex: state.key_hex,
            key_len: state.key_len,
            input_hex: state.input_hex,
            input_len: state.input_len,
            output_hex: hex(value, 128),
            output_len: lenOf(value),
            verified: Boolean(result)
        });
        state.input_hex = '';
        state.input_len = 0;
        state.truncated = false;
    });

    hookAll('javax.crypto.KeyGenerator', 'generateKey', 'KeyGenerator.generateKey', function (generator, args, result) {
        var algorithm = '';
        try {
            algorithm = String(generator.getAlgorithm() || '');
        } catch (ignored) {}
        var key = keyInfo(result);
        sendCrypto({
            op: 'KeyGenerator.generateKey',
            source: 'javax.crypto.KeyGenerator',
            algorithm: algorithm,
            key_hex: key.key_hex,
            key_len: key.key_len,
            key_alg: key.key_alg
        });
    });

    hookAll('android.util.Base64', 'encodeToString', 'Base64.encodeToString', function (cls, args, result) {
        log('Base64.encode in=' + preview(args[0], 48) + ' out=' + String(result).slice(0, 160), 'debug');
    });

    hookAll('android.util.Base64', 'encode', 'Base64.encode', function (cls, args, result) {
        log('Base64.encode bytes in=' + preview(args[0], 48) + ' out=' + preview(result, 160), 'debug');
    });

    hookAll('android.util.Base64', 'decode', 'Base64.decode', function (cls, args, result) {
        log('Base64.decode in=' + String(args[0]).slice(0, 160) + ' out=' + preview(result, 48), 'debug');
    });

    hookAll('java.util.Base64$Encoder', 'encodeToString', 'java.util.Base64.encodeToString', function (cls, args, result) {
        log('Base64.encode in=' + preview(args[0], 48) + ' out=' + String(result).slice(0, 160), 'debug');
    });

    hookAll('java.util.Base64$Decoder', 'decode', 'java.util.Base64.decode', function (cls, args, result) {
        log('Base64.decode out=' + preview(result, 48), 'debug');
    });
});
