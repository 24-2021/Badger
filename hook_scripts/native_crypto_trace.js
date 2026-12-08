/*
 * Native crypto tracer (experimental).
 *
 * Hooks exported BoringSSL/OpenSSL AES and EVP entry points.  It emits the
 * same type:"crypto" event shape as crypto_trace.js so Badger's dynamic
 * decryptor can correlate captured request bodies with key/IV bytes.
 *
 * Limitations: statically linked or stripped crypto, custom engines, hardware
 * keystores, and opaque provider contexts cannot be reconstructed.  Some apps
 * are unstable when native crypto is hooked; load this script only on an
 * authorized test device and expect process restarts.
 */
"use strict";

var MAX_DATA = 4096;
var MAX_TAG = 64;
var ctxs = {};
var aesKeys = {};

function findExport(name) {
    try {
        return Module.findExportByName(null, name) || null;
    } catch (e) {
        return null;
    }
}

function toInt(value, fallback) {
    try {
        if (value === null || value === undefined) {
            return fallback || 0;
        }
        if (typeof value.toInt32 === "function") {
            return value.toInt32();
        }
        return Number(value) || 0;
    } catch (e) {
        return fallback || 0;
    }
}

function readHex(ptr, size) {
    if (!ptr || ptr.isNull() || size <= 0) {
        return "";
    }
    var length = Math.min(toInt(size, 0), MAX_DATA);
    if (length <= 0) {
        return "";
    }
    try {
        var buffer = ptr.readByteArray(length);
        if (!buffer) {
            return "";
        }
        var bytes = new Uint8Array(buffer);
        var parts = [];
        for (var i = 0; i < bytes.length; i++) {
            parts.push(("0" + bytes[i].toString(16)).slice(-2));
        }
        return parts.join("");
    } catch (e) {
        return "";
    }
}

function readInt(ptr, fallback) {
    if (!ptr || ptr.isNull()) {
        return fallback || 0;
    }
    try {
        return ptr.readInt();
    } catch (e) {
        return fallback || 0;
    }
}

function emit(event) {
    try {
        event.type = "crypto";
        event.source = "native";
        event.time = Date.now();
        send(event);
    } catch (e) {
        /* Never let tracing break the target process. */
    }
}

var cipherNameFn = findExport("EVP_CIPHER_get0_name") || findExport("EVP_CIPHER_name");
var keyLenFn = findExport("EVP_CIPHER_key_length");
var ivLenFn = findExport("EVP_CIPHER_iv_length");

function cipherName(type) {
    if (!cipherNameFn || !type || type.isNull()) {
        return "";
    }
    try {
        var namePtr = cipherNameFn(type);
        if (!namePtr || namePtr.isNull()) {
            return "";
        }
        return namePtr.readCString() || "";
    } catch (e) {
        return "";
    }
}

function parseCipher(name) {
    var lower = String(name || "").toLowerCase();
    var mode = "";
    var modes = ["gcm", "cbc", "ctr", "cfb", "ofb", "ecb"];
    for (var i = 0; i < modes.length; i++) {
        if (lower.indexOf(modes[i]) >= 0) {
            mode = modes[i].toUpperCase();
            break;
        }
    }
    var algorithm = "native";
    if (lower.indexOf("aes") >= 0) {
        algorithm = "AES";
    } else if (lower.indexOf("chacha") >= 0) {
        algorithm = "CHACHA20";
    }
    return {algorithm: algorithm, mode: mode, padding: ""};
}

function cipherKeyLen(type, fallback) {
    if (keyLenFn && type && !type.isNull()) {
        try {
            var n = keyLenFn(type);
            if (n > 0) {
                return n;
            }
        } catch (e) {
            /* fall through */
        }
    }
    return fallback || 16;
}

function cipherIvLen(type, fallback) {
    if (ivLenFn && type && !type.isNull()) {
        try {
            var n = ivLenFn(type);
            if (n > 0) {
                return n;
            }
        } catch (e) {
            /* fall through */
        }
    }
    return fallback || 16;
}

function baseFields(info) {
    var fields = {
        algorithm: info.algorithm || "native",
        mode: info.mode || "",
        padding: info.padding || ""
    };
    if (info.key_hex) {
        fields.key_hex = info.key_hex;
    }
    if (info.iv_hex) {
        fields.iv_hex = info.iv_hex;
    }
    if (info.tag_hex) {
        fields.tag_hex = info.tag_hex;
    }
    if (info.aad_hex) {
        fields.aad_hex = info.aad_hex;
    }
    return fields;
}

function hookAesKey(symbol) {
    var addr = findExport(symbol);
    if (!addr) {
        return;
    }
    Interceptor.attach(addr, {
        onEnter: function (args) {
            this.userKey = args[0];
            this.bits = toInt(args[1], 128);
            this.key = args[2];
        },
        onLeave: function () {
            if (!this.key || this.key.isNull()) {
                return;
            }
            var length = Math.max(1, Math.min(64, Math.floor(this.bits / 8)));
            var hex = readHex(this.userKey, length);
            if (hex) {
                aesKeys[this.key.toString()] = hex;
            }
        }
    });
}

function hookAesBlock(symbol, opmode) {
    var addr = findExport(symbol);
    if (!addr) {
        return;
    }
    Interceptor.attach(addr, {
        onEnter: function (args) {
            this.inputPtr = args[0];
            this.outputPtr = args[1];
            this.keyPtr = args[2];
            this.inputHex = readHex(args[0], 16);
            this.keyHex = this.keyPtr && !this.keyPtr.isNull()
                ? (aesKeys[this.keyPtr.toString()] || "")
                : "";
        },
        onLeave: function () {
            emit({
                op: symbol,
                opmode: opmode,
                algorithm: "AES",
                mode: "ECB",
                key_hex: this.keyHex,
                input_hex: this.inputHex,
                input_len: this.inputHex.length / 2,
                output_hex: readHex(this.outputPtr, 16),
                output_len: 16
            });
        }
    });
}

function hookAesMode(symbol, mode, encArg, ivArg, fixedOpmode) {
    var addr = findExport(symbol);
    if (!addr) {
        return;
    }
    Interceptor.attach(addr, {
        onEnter: function (args) {
            this.inputPtr = args[0];
            this.outputPtr = args[1];
            this.length = Math.max(0, Math.min(toInt(args[2], 0), MAX_DATA));
            this.keyPtr = args[3];
            this.ivPtr = args[ivArg];
            this.enc = fixedOpmode
                ? fixedOpmode === "ENCRYPT"
                : toInt(args[encArg], 1) !== 0;
            this.inputHex = readHex(this.inputPtr, this.length);
            this.ivHex = readHex(this.ivPtr, 16);
            this.keyHex = this.keyPtr && !this.keyPtr.isNull()
                ? (aesKeys[this.keyPtr.toString()] || "")
                : "";
        },
        onLeave: function () {
            emit({
                op: symbol,
                opmode: this.enc ? "ENCRYPT" : "DECRYPT",
                algorithm: "AES",
                mode: mode,
                key_hex: this.keyHex,
                iv_hex: this.ivHex,
                input_hex: this.inputHex,
                input_len: this.inputHex.length / 2,
                output_hex: readHex(this.outputPtr, this.length),
                output_len: this.length
            });
        }
    });
}

function hookEvpInit(symbol, fixedOpmode, encArg) {
    var addr = findExport(symbol);
    if (!addr) {
        return;
    }
    Interceptor.attach(addr, {
        onEnter: function (args) {
            this.ctx = args[0];
            this.type = args[1];
            this.keyPtr = args[3];
            this.ivPtr = args[4];
            this.name = cipherName(this.type);
            this.spec = parseCipher(this.name);
            this.opmode = fixedOpmode || (toInt(args[encArg], 1) !== 0 ? "ENCRYPT" : "DECRYPT");
            this.keyHex = readHex(this.keyPtr, cipherKeyLen(this.type, 16));
            this.ivHex = readHex(this.ivPtr, cipherIvLen(this.type, 16));
        },
        onLeave: function () {
            if (!this.ctx || this.ctx.isNull()) {
                return;
            }
            var id = this.ctx.toString();
            var info = ctxs[id] || {};
            info.algorithm = this.spec.algorithm;
            info.mode = this.spec.mode;
            info.padding = this.spec.padding;
            info.opmode = this.opmode;
            info.cipher_name = this.name || "";
            if (this.keyHex) {
                info.key_hex = this.keyHex;
            }
            if (this.ivHex) {
                info.iv_hex = this.ivHex;
            }
            ctxs[id] = info;
        }
    });
}

function hookEvpUpdate(symbol, fixedOpmode) {
    var addr = findExport(symbol);
    if (!addr) {
        return;
    }
    Interceptor.attach(addr, {
        onEnter: function (args) {
            this.ctx = args[0];
            this.outputPtr = args[1];
            this.outputLenPtr = args[2];
            this.inputPtr = args[3];
            this.inputLen = Math.max(0, Math.min(toInt(args[4], 0), MAX_DATA));
            this.inputHex = readHex(this.inputPtr, this.inputLen);
            this.info = this.ctx && !this.ctx.isNull()
                ? (ctxs[this.ctx.toString()] || {})
                : {};
        },
        onLeave: function () {
            var outputLen = Math.max(0, Math.min(readInt(this.outputLenPtr, 0), MAX_DATA));
            var outputHex = readHex(this.outputPtr, outputLen);
            var fields = baseFields(this.info);
            fields.op = symbol;
            fields.opmode = fixedOpmode || this.info.opmode || "";
            fields.input_hex = this.inputHex;
            fields.input_len = this.inputHex.length / 2;
            fields.output_hex = outputHex;
            fields.output_len = outputHex.length / 2;
            emit(fields);
        }
    });
}

function hookEvpFinal(symbol, fixedOpmode) {
    var addr = findExport(symbol);
    if (!addr) {
        return;
    }
    Interceptor.attach(addr, {
        onEnter: function (args) {
            this.ctx = args[0];
            this.outputPtr = args[1];
            this.outputLenPtr = args[2];
            this.info = this.ctx && !this.ctx.isNull()
                ? (ctxs[this.ctx.toString()] || {})
                : {};
        },
        onLeave: function () {
            var outputLen = Math.max(0, Math.min(readInt(this.outputLenPtr, 0), MAX_DATA));
            var fields = baseFields(this.info);
            fields.op = symbol;
            fields.opmode = fixedOpmode || this.info.opmode || "";
            fields.input_hex = "";
            fields.input_len = 0;
            fields.output_hex = readHex(this.outputPtr, outputLen);
            fields.output_len = fields.output_hex.length / 2;
            emit(fields);
        }
    });
}

hookAesKey("AES_set_encrypt_key");
hookAesKey("AES_set_decrypt_key");
hookAesBlock("AES_encrypt", "ENCRYPT");
hookAesBlock("AES_decrypt", "DECRYPT");
hookAesMode("AES_cbc_encrypt", "CBC", 5, 4);
hookAesMode("AES_cfb128_encrypt", "CFB", 6, 4);
hookAesMode("AES_ctr128_encrypt", "CTR", 6, 4, "ENCRYPT");

hookEvpInit("EVP_EncryptInit_ex", "ENCRYPT", 0);
hookEvpInit("EVP_DecryptInit_ex", "DECRYPT", 0);
hookEvpInit("EVP_CipherInit_ex", "", 5);
hookEvpUpdate("EVP_EncryptUpdate", "ENCRYPT");
hookEvpUpdate("EVP_DecryptUpdate", "DECRYPT");
hookEvpUpdate("EVP_CipherUpdate", "");
hookEvpFinal("EVP_EncryptFinal_ex", "ENCRYPT");
hookEvpFinal("EVP_DecryptFinal_ex", "DECRYPT");
