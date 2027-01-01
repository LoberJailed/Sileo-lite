import Foundation
import JavaScriptCore

/// Pre-install runtime simulation. The context has no RemoteCall, libkrw, VFS,
/// UIKit, or file-system bridge. Every bridge name exposed to the script is a
/// recording mock implemented below. This is capability isolation inside
/// JavaScriptCore, not a claim of a separate hardware/kernel security boundary.
enum TweakSandbox {
    static let stepLimit = 80_000
    static let maximumSourceBytes = 512 * 1024

    private final class Recorder {
        var calls: [String: Int] = [:]
        var logs: [String] = []
        var errors: [String] = []
        let values: [String: String]
        init(values: [String: String]) { self.values = values }
        func record(_ name: String) {
            calls[name, default: 0] += 1
        }
    }

    static func simulate(script: String, manifest: TweakManifest?, configuration: [String: String]? = nil, timeout: TimeInterval = 2.0) async -> SandboxSimulationResult {
        var result = SandboxSimulationResult(status: "not started")
        guard script.utf8.count <= maximumSourceBytes else {
            result.status = "policyDenied"
            result.errors = ["Script exceeds the \(maximumSourceBytes / 1024) KiB sandbox source limit"]
            return result
        }
        let values = resolvedValues(manifest: manifest, configuration: configuration)
        let ast: [String: Any]
        do {
            ast = try JavaScriptParser.parse(script).ast
        } catch {
            result.status = "syntaxError"
            result.errors = [error.localizedDescription]
            return result
        }
        let instrumented: String
        do {
            instrumented = try instrument(ast: ast, source: script)
        } catch {
            result.status = "instrumentationError"
            result.errors = [error.localizedDescription]
            return result
        }
        let start = Date()
        let recorder = Recorder(values: values)
        let output = await Task.detached(priority: .userInitiated) {
            runInstrumented(instrumented, recorder: recorder)
        }.value
        result.durationMilliseconds = Int(Date().timeIntervalSince(start) * 1000)
        result.executed = output.evaluated
        result.status = output.status
        result.errors = output.errors
        result.logs = Array(recorder.logs.prefix(100))
        result.apiCalls = recorder.calls
        result.timersCreated = recorder.calls["timer.create", default: 0]
        result.timersRemaining = output.timersRemaining
        if recorder.calls["timer.create", default: 0] > recorder.calls["timer.clear", default: 0] {
            result.warnings.append("Timers remained registered when the simulation stopped")
        }
        if recorder.calls["dz_zero_system_file_page", default: 0] > 0 {
            result.warnings.append("A privileged VFS page-zero call was requested; the mock denied it")
        }
        _ = timeout
        return result
    }

    static func resolvedValues(manifest: TweakManifest?, configuration: [String: String]?) -> [String: String] {
        var values: [String: String] = [:]
        for field in manifest?.config ?? [] { values[field.key] = field.defaultValue }
        for (key, value) in configuration ?? [:] { values[key] = value }
        return values
    }

    private static func runInstrumented(_ source: String, recorder: Recorder) -> (evaluated: Bool, status: String, errors: [String], timersRemaining: Int) {
        guard let context = JSContext() else {
            return (false, "unavailable", ["Unable to create isolated JavaScriptCore context"], 0)
        }
        var errors: [String] = []
        let recordBlock: @convention(block) (JSValue, JSValue) -> Void = { name, detail in
            let key = name.toString() ?? "unknown"
            recorder.record(key)
            if key == "log" { recorder.logs.append(String((detail.toString() ?? "").prefix(500))) }
        }
        context.setObject(unsafeBitCast(recordBlock, to: AnyObject.self), forKeyedSubscript: "__host_record" as NSString)
        let prefBlock: @convention(block) (JSValue) -> String = { key in
            let name = key.toString() ?? ""
            recorder.record("pref.read")
            return recorder.values[name] ?? ""
        }
        context.setObject(unsafeBitCast(prefBlock, to: AnyObject.self), forKeyedSubscript: "__host_pref_str" as NSString)
        context.evaluateScript(prelude(stepLimit: stepLimit))
        guard context.exception == nil else {
            return (false, "unavailable", ["Sandbox prelude failed: \(context.exception?.toString() ?? "unknown")"], 0)
        }
        _ = context.evaluateScript(source)
        let mainException = context.exception
        var status = "completed"
        if mainException != nil {
            let message = mainException?.toString() ?? "Unknown runtime error"
            errors.append(message)
            if message.contains("SILEO_SANDBOX_STEP_LIMIT") { status = "stepLimitExceeded" }
            else if message.contains("SILEO_SANDBOX_API_LIMIT") { status = "apiLimitExceeded" }
            else if message.contains("SILEO_SANDBOX_DENIED") { status = "policyDenied" }
            else { status = "exception" }
        }
        var timersRemaining = 0
        if status == "completed" || status == "exception" {
            // Run every queued one-shot callback at most once and repeating
            // callbacks at most once, without waiting for wall-clock delays.
            _ = context.evaluateScript("__sl_drainTimers(300);")
            if let timerException = context.exception {
                let message = timerException.toString() ?? "Timer callback failed"
                errors.append(message)
                if message.contains("SILEO_SANDBOX_STEP_LIMIT") { status = "stepLimitExceeded" }
                else if errors.count == 1 { status = "exception" }
            }
            if let value = context.evaluateScript("__timers.length"), !value.isUndefined {
                timersRemaining = Int(value.toInt32())
            }
        }
        return (true, status, errors, timersRemaining)
    }

    private static func prelude(stepLimit: Int) -> String {
        return """
        var __ticks = 0;
        var __maxTicks = \(stepLimit);
        function __tick() {
            __ticks += 1;
            if (__ticks > __maxTicks) { throw new Error("SILEO_SANDBOX_STEP_LIMIT"); }
        }
        var __timers = [];
        var __nextTimer = 1;
        var __apiCalls = 0;
        function __record(name, detail) {
            __apiCalls += 1;
            if (__apiCalls > 50000) { throw new Error("SILEO_SANDBOX_API_LIMIT"); }
            __host_record(String(name), String(detail === undefined ? "" : detail));
        }
        function setTimeout(fn, delay) {
            if (typeof fn !== "function") { return 0; }
            if (__timers.length > 256) { throw new Error("SILEO_SANDBOX_API_LIMIT"); }
            var id = __nextTimer++;
            __timers.push({id:id, fn:fn, repeating:false});
            __record("timer.create", "setTimeout");
            return id;
        }
        function setInterval(fn, delay) {
            if (typeof fn !== "function") { return 0; }
            if (__timers.length > 256) { throw new Error("SILEO_SANDBOX_API_LIMIT"); }
            var id = __nextTimer++;
            __timers.push({id:id, fn:fn, repeating:true});
            __record("timer.create", "setInterval");
            return id;
        }
        function clearTimeout(id) {
            __timers = __timers.filter(function (timer) { return timer.id !== id; });
            __record("timer.clear", "clearTimeout");
        }
        function clearInterval(id) {
            __timers = __timers.filter(function (timer) { return timer.id !== id; });
            __record("timer.clear", "clearInterval");
        }
        function __sl_drainTimers(limit) {
            var snapshot = __timers.slice(0);
            __timers = [];
            var count = Math.min(snapshot.length, limit);
            for (var i = 0; i < count; i++) {
                snapshot[i].fn();
                if (snapshot[i].repeating) { __record("timer.repeating", "simulated once"); }
            }
        }
        function log(value) { __record("log", String(value)); }
        function r_pref_str(key) { __record("r_pref_str", String(key)); return String(__host_pref_str(String(key))); }
        function r_pref_num(key) { __record("r_pref_num", String(key)); var n = Number(__host_pref_str(String(key))); return isFinite(n) ? n : 0; }
        function r_pref_bool(key) { __record("r_pref_bool", String(key)); var v = String(__host_pref_str(String(key))).toLowerCase(); return v === "true" || v === "1" || v === "yes" || v === "on"; }
        function r_class(name) { __record("r_class", String(name)); return "0x1000"; }
        function r_sel(name) { __record("r_sel", String(name)); return "0x2000"; }
        function r_responds(target, sel) { __record("r_responds", String(sel)); return false; }
        function r_msg2(target, sel, a, b, c, d) { __record("r_msg2", String(sel)); return "0x0"; }
        function r_msg2_main(target, sel, a, b, c, d) { __record("r_msg2_main", String(sel)); return "0x0"; }
        function r_msg2_main_diagnostic(target, sel, a, b, c, d) {
            __record("r_msg2_main_diagnostic", String(sel));
            return JSON.stringify({schema:1, status:"sandbox_mock_unavailable", callbackEntered:false,
                callbackReturned:false, syncOK:false, value:"0x0", transportVerified:false});
        }
        function r_nsstr(value) { __record("r_nsstr", String(value)); return "0x3000"; }
        function dz_zero_system_file_page(path, offset) { __record("dz_zero_system_file_page", String(path)); throw new Error("SILEO_SANDBOX_DENIED: VFS page mutation is unavailable in the simulator"); }
        function on_cleanup(fn) { __record("on_cleanup", "callback"); return typeof fn === "function"; }
        function sileo_gravity_apply(options) { __record("sileo_gravity_apply", "mock"); return true; }
        function sileo_gravity_stop() { __record("sileo_gravity_stop", "mock"); return true; }
        function sileo_snow_apply(options) { __record("sileo_snow_apply", "mock"); return true; }
        function sileo_snow_stop() { __record("sileo_snow_stop", "mock"); return true; }
        function sileo_icon_shapes_apply(options) { __record("sileo_icon_shapes_apply", "mock"); return true; }
        function sileo_icon_shapes_stop() { __record("sileo_icon_shapes_stop", "mock"); return true; }
        function sileo_icon_bounce_apply(options) { __record("sileo_icon_bounce_apply", "mock"); return true; }
        function sileo_icon_bounce_stop() { __record("sileo_icon_bounce_stop", "mock"); return true; }
        function sileo_cylinder_apply(options) { __record("sileo_cylinder_apply", "mock"); return true; }
        function sileo_cylinder_stop() { __record("sileo_cylinder_stop", "mock"); return true; }
        function sileo_icon_orbit_apply(options) { __record("sileo_icon_orbit_apply", "mock"); return true; }
        function sileo_icon_orbit_stop() { __record("sileo_icon_orbit_stop", "mock"); return true; }
        function sileo_anitime_apply(options) { __record("sileo_anitime_apply", "mock"); return true; }
        function sileo_anitime_stop() { __record("sileo_anitime_stop", "mock"); return true; }
        function sileo_status_clock_apply(options) { __record("sileo_status_clock_apply", "mock"); return true; }
        function sileo_status_clock_stop() { __record("sileo_status_clock_stop", "mock"); return true; }
        function sileo_statusbar_colors_apply(options) { __record("sileo_statusbar_colors_apply", "mock"); return true; }
        function sileo_statusbar_colors_stop() { __record("sileo_statusbar_colors_stop", "mock"); return true; }
        function sileo_island_glow_apply(options) { __record("sileo_island_glow_apply", "mock"); return true; }
        function sileo_island_glow_stop() { __record("sileo_island_glow_stop", "mock"); return true; }
        """
    }

    /// Instruments every loop/function body using Esprima ranges with a
    /// cooperative tick. A step bomb cannot run forever; it throws into JSC.
    private static func instrument(ast: [String: Any], source: String) throws -> String {
        var edits: [(index: Int, order: Int, text: String)] = []
        var counter = 0
        func range(_ node: [String: Any]) -> (Int, Int)? {
            guard let list = node["range"] as? [NSNumber], list.count == 2 else { return nil }
            return (list[0].intValue, list[1].intValue)
        }
        func add(_ index: Int, _ text: String) {
            counter += 1
            edits.append((index, counter, text))
        }
        func walk(_ value: Any) {
            guard let node = value as? [String: Any] else {
                if let list = value as? [[String: Any]] { list.forEach(walk) }
                return
            }
            let type = node["type"] as? String ?? ""
            if ["WhileStatement", "DoWhileStatement", "ForStatement", "ForInStatement", "ForOfStatement"].contains(type),
               let body = node["body"] as? [String: Any], let (start, end) = range(body) {
                add(start, "{ __tick(); ")
                add(end, " }")
            }
            if type == "FunctionDeclaration" || type == "FunctionExpression" || type == "ArrowFunctionExpression" {
                if let body = node["body"] as? [String: Any], let (start, end) = range(body) {
                    if body["type"] as? String == "BlockStatement" {
                        add(start + 1, " __tick(); ")
                    } else if type == "ArrowFunctionExpression" {
                        add(start, "{ __tick(); return (")
                        add(end, "); }")
                    }
                }
            }
            for (key, value) in node where key != "loc" && key != "range" { walk(value) }
        }
        walk(ast)
        guard let data = source.data(using: .utf8) else { return source }
        #if DEBUG
        _ = data // offsets are UTF-16 code unit indices from Esprima
        #endif
        let utf16 = Array(source.utf16)
        var output: [UInt16] = []
        let grouped = Dictionary(grouping: edits, by: \.index)
        var cursor = 0
        for index in grouped.keys.sorted() {
            guard index >= 0, index <= utf16.count, index >= cursor else {
                throw JavaScriptParseError.syntax("Instrumentation ranges overlapped")
            }
            output.append(contentsOf: utf16[cursor..<index])
            let insertions = (grouped[index] ?? []).sorted { $0.order < $1.order }
            for edit in insertions { output.append(contentsOf: edit.text.utf16) }
            cursor = index
        }
        output.append(contentsOf: utf16[cursor...])
        return String(decoding: output, as: UTF16.self)
    }
}
