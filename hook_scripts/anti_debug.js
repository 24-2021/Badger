/**
 * app-kai — local anti-debug bypass
 *
 * Hooks the Java APIs most apps use to notice a debugger.  Native ptrace
 * checks can still detect Frida; pair this with a kernel-level hiding
 * solution if the target is hardened.
 */
'use strict';

var TAG = 'AntiDbg';

function log(msg, level) {
    send({type: 'log', level: level || 'info', tag: TAG, msg: String(msg)});
}

Java.perform(function () {
    try {
        var Debug = Java.use('android.os.Debug');
        Debug.isDebuggerConnected.implementation = function () {
            log('isDebuggerConnected() -> false', 'debug');
            return false;
        };
        try {
            Debug.waitForDebugger.implementation = function () {
                log('waitForDebugger() -> no-op', 'info');
            };
        } catch (e) {}
        log('已挂载: android.os.Debug', 'debug');
    } catch (e) {
        log('Debug hook 失败: ' + e, 'error');
    }

    try {
        var System = Java.use('java.lang.System');
        var getProperty = System.getProperty.overload('java.lang.String');
        getProperty.implementation = function (key) {
            var value = getProperty.call(this, key);
            if (key === 'java.vm.debug' || key === 'debug') {
                log('System.getProperty(' + key + ') -> false', 'debug');
                return 'false';
            }
            return value;
        };
    } catch (e) {
        log('System.getProperty hook 失败: ' + e, 'debug');
    }

    try {
        var Thread = Java.use('java.lang.Thread');
        Thread.isDebugged.implementation = function () {
            return false;
        };
    } catch (e) {
        // isDebugged does not exist on all Android versions.
    }
});
