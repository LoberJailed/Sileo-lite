import Foundation
import JavaScriptCore

enum JavaScriptParseError: LocalizedError {
    case parserUnavailable
    case syntax(String)

    var errorDescription: String? {
        switch self {
        case .parserUnavailable: return "The bundled Esprima parser is unavailable"
        case .syntax(let message): return "JavaScript syntax error: \(message)"
        }
    }
}

/// Real ECMAScript AST parsing with the vendored Esprima 4.0.1 parser in an
/// isolated JavaScriptCore context. The analyzed script is passed only to the
/// parser and is never evaluated by this type.
enum JavaScriptParser {
    struct ParseResult {
        let ast: [String: Any]
    }

    private static let parserSource: String? = {
        guard let url = Bundle.main.url(forResource: "esprima", withExtension: "js"),
              let source = try? String(contentsOf: url, encoding: .utf8) else { return nil }
        return source
    }()

    static func parse(_ source: String) throws -> ParseResult {
        guard let esprima = parserSource else { throw JavaScriptParseError.parserUnavailable }
        guard let context = JSContext() else { throw JavaScriptParseError.parserUnavailable }
        var syntaxMessage: String?
        context.exceptionHandler = { _, exception in syntaxMessage = exception?.toString() ?? "Unknown parse failure" }
        context.evaluateScript(esprima)
        guard context.exception == nil,
              context.evaluateScript("var __slParse = function(s){ return JSON.stringify(esprima.parseScript(s,{loc:true,range:true})); };") != nil,
              context.exception == nil else {
            throw JavaScriptParseError.syntax(syntaxMessage ?? "Parser initialization failed")
        }
        guard let string = context.objectForKeyedSubscript("__slParse").call(withArguments: [source]).toString(),
              let data = string.data(using: .utf8),
              let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw JavaScriptParseError.syntax(syntaxMessage ?? "Parser returned no AST")
        }
        return ParseResult(ast: object)
    }
}

/// Static analysis of a JavaScript package before installation. Findings are
/// risk assessments, not proof of malicious intent or a kernel-panic oracle.
enum SecurityAnalyzer {
    static let knownRuntimeAPIs: Set<String> = [
        "log", "r_pref_str", "r_pref_num", "r_pref_bool", "r_class", "r_sel", "r_responds",
        "r_msg2", "r_msg2_main", "r_msg2_main_diagnostic", "r_nsstr", "dz_zero_system_file_page",
        "on_cleanup",
        "sileo_gravity_apply", "sileo_gravity_stop",
        "sileo_snow_apply", "sileo_snow_stop",
        "sileo_icon_shapes_apply", "sileo_icon_shapes_stop",
        "sileo_icon_bounce_apply", "sileo_icon_bounce_stop",
        "sileo_cylinder_apply", "sileo_cylinder_stop",
        "sileo_icon_orbit_apply", "sileo_icon_orbit_stop",
        "sileo_anitime_apply", "sileo_anitime_stop",
        "sileo_status_clock_apply", "sileo_status_clock_stop",
        "sileo_statusbar_colors_apply", "sileo_statusbar_colors_stop",
        "sileo_island_glow_apply", "sileo_island_glow_stop",
        "setTimeout", "clearTimeout", "setInterval", "clearInterval"
    ]

    private static let standardGlobals: Set<String> = [
        "log", "parseInt", "parseFloat", "isNaN", "isFinite", "Number", "String", "Boolean",
        "Object", "Array", "JSON", "Math", "Date", "RegExp", "Error", "TypeError", "RangeError",
        "EvalError", "SyntaxError", "ReferenceError", "URIError", "encodeURIComponent", "decodeURIComponent",
        "encodeURI", "decodeURI", "escape", "unescape", "Symbol", "Map", "Set", "WeakMap", "WeakSet",
        "Promise", "BigInt", "Int8Array", "Uint8Array", "Uint8ClampedArray", "Int16Array", "Uint16Array",
        "Int32Array", "Uint32Array", "Float32Array", "Float64Array", "ArrayBuffer", "DataView", "Atomics",
        "setTimeout", "clearTimeout", "setInterval", "clearInterval", "print"
    ]

    private struct Context {
        var tryDepth = 0
        var functionDepth = 0
    }

    static func analyze(script: String, manifest: TweakManifest?, snapshot: DeviceSnapshot) -> SecurityReport {
        let lines = script.components(separatedBy: .newlines)
        var report = SecurityReport()
        guard !script.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            report.staticStatus = "Incomplete (empty script)"
            report.findings = [SecurityFinding(severity: .medium, category: "Analysis", title: "Empty JavaScript entry point", detail: "The package contains no executable JavaScript. Compatibility cannot be assessed.", confidence: .high, ruleID: "js.empty")]
            report.compatibilityScore = 0; report.securityScore = 50; report.confidence = .low
            report.trust = .suspicious; report.summary = "The JavaScript entry point is empty."
            return report
        }
        let parseResult: JavaScriptParser.ParseResult
        do {
            parseResult = try JavaScriptParser.parse(script)
        } catch {
            report.staticStatus = "Syntax error"
            report.confidence = .unknown
            report.findings.append(SecurityFinding(severity: .high, category: "Parser", title: "Script cannot be parsed", detail: "The bundled Esprima parser rejected this script: \(error.localizedDescription). Runtime compatibility cannot be established.", confidence: .high, ruleID: "js.parse"))
            report.compatibilityScore = 0; report.securityScore = 25; report.trust = .suspicious
            report.summary = "Syntax analysis failed; installation should be blocked until the script parses cleanly."
            return report
        }

        let declared = declaredFunctions(in: parseResult.ast)
        var findings: [SecurityFinding] = []
        var detectedAPIs = Set<String>()
        var permissions = Set<String>()
        var intervalCount = 0
        var clearIntervalCount = 0
        var timeoutCount = 0
        var clearTimeoutCount = 0
        var dynamicConstructSeen = false
        var privilegedCallSeen = false
        var highestKernelRisk: KernelRisk = .none
        var possibleRespring: RespringNeed = .none
        var analysisIncomplete = false

        func evidence(_ node: [String: Any]?) -> (line: Int?, text: String?) {
            guard let loc = node?["loc"] as? [String: Any],
                  let start = loc["start"] as? [String: Any],
                  let line = start["line"] as? Int, line >= 1, line <= lines.count else { return (nil, nil) }
            return (line, lines[line - 1].trimmingCharacters(in: .whitespaces).prefix(180).description)
        }
        func add(_ severity: FindingSeverity, _ category: String, _ title: String, _ detail: String,
                 node: [String: Any]? = nil, confidence: AnalysisConfidence = .high, rule: String) {
            let e = evidence(node)
            findings.append(SecurityFinding(severity: severity, category: category, title: title, detail: detail,
                                            evidence: e.text, line: e.line, confidence: confidence, ruleID: rule))
        }
        func identifierName(_ node: [String: Any]) -> String? {
            node["name"] as? String
        }
        func literalString(_ node: [String: Any]?) -> String? {
            guard let node, node["type"] as? String == "Literal" else { return nil }
            return node["value"] as? String
        }
        func argumentNodes(_ node: [String: Any]) -> [[String: Any]] {
            // Array downcasts are all-or-nothing across bridged collections;
            // map element by element so one exotic argument cannot hide the
            // rest of an API call from review.
            (node["arguments"] as? [Any] ?? []).compactMap { $0 as? [String: Any] }
        }
        func rootIdentifier(_ node: [String: Any]) -> String? {
            var current = node
            while (current["type"] as? String) == "MemberExpression",
                  let object = current["object"] as? [String: Any] { current = object }
            return (current["type"] as? String) == "Identifier" ? current["name"] as? String : nil
        }
        func containsType(_ node: [String: Any]?, type: String) -> Bool {
            guard let node else { return false }
            if node["type"] as? String == type { return true }
            for (key, value) in node where key != "loc" && key != "range" {
                if let child = value as? [String: Any], containsType(child, type: type) { return true }
                if let list = value as? [[String: Any]], list.contains(where: { containsType($0, type: type) }) { return true }
            }
            return false
        }
        func containsLoopBreak(_ node: [String: Any], rootLoop: Bool = true) -> Bool {
            let type = node["type"] as? String ?? ""
            if !rootLoop && (type == "FunctionDeclaration" || type == "FunctionExpression" || type == "ArrowFunctionExpression") { return false }
            if !rootLoop && ["WhileStatement", "DoWhileStatement", "ForStatement", "ForInStatement", "ForOfStatement"].contains(type) {
                // A nested loop's break does not break the outer loop.
                return false
            }
            if type == "BreakStatement" { return true }
            for (key, value) in node where key != "loc" && key != "range" {
                if let child = value as? [String: Any], containsLoopBreak(child, rootLoop: false) { return true }
                if let list = value as? [[String: Any]], list.contains(where: { containsLoopBreak($0, rootLoop: false) }) { return true }
            }
            return false
        }
        func callbackIsGuarded(_ function: [String: Any]) -> Bool {
            guard let body = function["body"] as? [String: Any] else { return false }
            return containsType(body, type: "TryStatement")
        }
        func containsPrivilegedCall(_ value: Any) -> Bool {
            if let list = value as? [Any] {
                return list.contains { containsPrivilegedCall($0) }
            }
            guard let node = value as? [String: Any] else { return false }
            if let type = node["type"] as? String,
               (type == "CallExpression" || type == "NewExpression"),
               let callee = node["callee"] as? [String: Any],
               callee["type"] as? String == "Identifier",
               let name = callee["name"] as? String,
               knownRuntimeAPIs.contains(name), name.hasPrefix("r_") { return true }
            for (key, child) in node where key != "loc" && key != "range" {
                if containsPrivilegedCall(child) { return true }
            }
            return false
        }

        func visit(_ node: [String: Any], _ context: Context) {
            let type = node["type"] as? String ?? ""
            var childContext = context

            switch type {
            case "TryStatement":
                if let block = node["block"] as? [String: Any] {
                    visit(block, Context(tryDepth: context.tryDepth + 1, functionDepth: context.functionDepth))
                }
                if let handler = node["handler"] as? [String: Any] { visit(handler, context) }
                if let finalizer = node["finalizer"] as? [String: Any] { visit(finalizer, context) }
                return
            case "FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression":
                childContext.functionDepth += 1
                childContext.tryDepth = 0
                if let body = node["body"] as? [String: Any] {
                    if body["type"] as? String == "BlockStatement" {
                        for (key, value) in body where key != "loc" && key != "range" {
                            if let child = value as? [String: Any] { visit(child, childContext) }
                            if let list = value as? [[String: Any]] { list.forEach { visit($0, childContext) } }
                        }
                        return
                    }
                    visit(body, childContext)
                }
                return
            case "WhileStatement", "DoWhileStatement":
                if let test = node["test"] as? [String: Any], isAlwaysTrue(test),
                   let body = node["body"] as? [String: Any], !containsLoopBreak(body) {
                    add(.high, "Control flow", "Potential infinite loop", "Loop condition is always true and no reachable break was found in its body. This is a static risk assessment, not proof of a hang.", node: node, rule: "js.infinite-loop")
                }
            case "ForStatement":
                let test = node["test"] as? [String: Any]
                let infinite = (node["init"] == nil || node["init"] is NSNull) && (test == nil || test is NSNull) && (node["update"] == nil || node["update"] is NSNull)
                if infinite || (test != nil && isAlwaysTrue(test!)),
                   let body = node["body"] as? [String: Any], !containsLoopBreak(body) {
                    add(.high, "Control flow", "Potential infinite loop", "for-loop has no terminating test or a constant-true test, and no break was found. Static assessment only.", node: node, rule: "js.infinite-loop")
                }
            case "ThrowStatement":
                if context.tryDepth == 0 {
                    add(.low, "Error handling", "Uncaught throw path", "A throw statement is not enclosed in a try block. The JavaScript execution wrapper reports this exception, but state changed before it may remain applied.", node: node, confidence: .medium, rule: "js.unhandled-throw")
                }
            case "NewExpression", "CallExpression":
                let callee = node["callee"] as? [String: Any] ?? [:]
                let calleeType = callee["type"] as? String ?? ""
                let calleeName = calleeType == "Identifier" ? (callee["name"] as? String) : nil

                if calleeName == "eval" || calleeName == "Function" || type == "NewExpression" && calleeName == "Function" {
                    add(.critical, "Dynamic code", "Dynamic code execution", "eval/Function can assemble code that is not visible to static analysis and can bypass API review.", node: node, rule: "js.dynamic-eval")
                    analysisIncomplete = true
                }
                if calleeType == "MemberExpression",
                   let property = callee["property"] as? [String: Any],
                   (property["name"] as? String) == "eval" || literalString(property) == "eval" {
                    add(.critical, "Dynamic code", "Indirect eval", "A member call to eval evaluates code outside this static review.", node: node, rule: "js.dynamic-eval")
                    analysisIncomplete = true
                }
                if calleeType == "MemberExpression", (callee["computed"] as? Bool) == true,
                   let property = callee["property"] as? [String: Any], property["type"] as? String != "Literal" {
                    add(.high, "Dynamic dispatch", "Computed method call", "A method name is computed at runtime; static checks cannot identify which function is called.", node: node, confidence: .medium, rule: "js.dynamic-member")
                    analysisIncomplete = true
                }
                if let name = calleeName {
                    if knownRuntimeAPIs.contains(name) {
                        detectedAPIs.insert(name)
                        if name == "dz_zero_system_file_page" {
                            add(.critical, "System filesystem", "Direct file-page zeroing API", "dz_zero_system_file_page changes a system asset page through VFS. Sileo-lite disables this primitive and blocks packages requesting it.", node: node, rule: "js.vfs-zero")
                            permissions.insert("vfs-write")
                            highestKernelRisk = .high
                        } else if name == "r_msg2" || name == "r_msg2_main" || name == "r_msg2_main_diagnostic" {
                            privilegedCallSeen = true
                            permissions.insert("remote-call")
                            if highestKernelRisk == .none { highestKernelRisk = .low }
                            let args = argumentNodes(node)
                            let selector = args.count > 1 ? literalString(args[1]) : nil
                            if selector == nil {
                                add(.high, "RemoteCall", "Dynamic Objective-C selector", "r_msg2's selector is not a string literal. Any Objective-C method could be invoked; static review cannot determine the capability.", node: node, confidence: .medium, rule: "js.dynamic-selector")
                                analysisIncomplete = true
                                highestKernelRisk = .unknown
                                possibleRespring = moreRestrictive(possibleRespring, .unknown)
                            } else if let selector {
                                inspectSelector(selector, node: node)
                                if selector.lowercased().contains("respring") { possibleRespring = .required; highestKernelRisk = .elevated }
                                possibleRespring = moreRestrictive(possibleRespring, .recommended)
                            }
                        } else if name == "r_sel" {
                            privilegedCallSeen = true
                            permissions.insert("remote-call")
                            if highestKernelRisk == .none { highestKernelRisk = .low }
                            let args = argumentNodes(node)
                            if args.isEmpty || literalString(args[0]) == nil {
                                add(.high, "RemoteCall", "Dynamic selector lookup", "r_sel receives a selector name that is not a string literal. The target method cannot be reviewed statically.", node: node, confidence: .medium, rule: "js.dynamic-selector")
                                analysisIncomplete = true
                                highestKernelRisk = .unknown
                                possibleRespring = moreRestrictive(possibleRespring, .unknown)
                            }
                            possibleRespring = moreRestrictive(possibleRespring, .recommended)
                        } else if name == "r_class" || name == "r_responds" {
                            privilegedCallSeen = true
                            permissions.insert("remote-call")
                            if highestKernelRisk == .none { highestKernelRisk = .low }
                            possibleRespring = moreRestrictive(possibleRespring, .recommended)
                        } else if name == "r_nsstr" {
                            privilegedCallSeen = true
                            permissions.insert("remote-call")
                            if highestKernelRisk == .none { highestKernelRisk = .low }
                            possibleRespring = moreRestrictive(possibleRespring, .recommended)
                        } else if name == "on_cleanup" {
                            permissions.insert("lifecycle-cleanup")
                        } else if name.hasPrefix("sileo_gravity_") {
                            privilegedCallSeen = true
                            permissions.insert("remote-call")
                            permissions.insert("springboard-physics")
                            if highestKernelRisk == .none { highestKernelRisk = .low }
                            possibleRespring = moreRestrictive(possibleRespring, .recommended)
                        } else if name.hasPrefix("sileo_snow_") {
                            privilegedCallSeen = true
                            permissions.insert("remote-call")
                            permissions.insert("home-snow")
                            if highestKernelRisk == .none { highestKernelRisk = .low }
                            possibleRespring = moreRestrictive(possibleRespring, .recommended)
                        } else if name.hasPrefix("sileo_icon_shapes_") {
                            privilegedCallSeen = true
                            permissions.insert("remote-call")
                            permissions.insert("icon-shapes")
                            if highestKernelRisk == .none { highestKernelRisk = .low }
                            possibleRespring = moreRestrictive(possibleRespring, .recommended)
                        } else if name.hasPrefix("sileo_icon_bounce_") {
                            privilegedCallSeen = true
                            permissions.insert("remote-call")
                            permissions.insert("icon-bounce")
                            if highestKernelRisk == .none { highestKernelRisk = .low }
                            possibleRespring = moreRestrictive(possibleRespring, .recommended)
                        } else if name.hasPrefix("sileo_cylinder_") {
                            privilegedCallSeen = true
                            permissions.insert("remote-call")
                            permissions.insert("cylinder")
                            if highestKernelRisk == .none { highestKernelRisk = .low }
                            possibleRespring = moreRestrictive(possibleRespring, .recommended)
                        } else if name.hasPrefix("sileo_icon_orbit_") {
                            privilegedCallSeen = true
                            permissions.insert("remote-call")
                            permissions.insert("sileo-icon-orbit")
                            if highestKernelRisk == .none { highestKernelRisk = .low }
                            possibleRespring = moreRestrictive(possibleRespring, .recommended)
                        } else if name.hasPrefix("sileo_anitime_") {
                            privilegedCallSeen = true
                            permissions.insert("remote-call")
                            permissions.insert("anitime")
                            if highestKernelRisk == .none { highestKernelRisk = .low }
                            possibleRespring = moreRestrictive(possibleRespring, .recommended)
                        } else if name.hasPrefix("sileo_status_clock_") {
                            privilegedCallSeen = true
                            permissions.insert("remote-call")
                            permissions.insert("status-clock")
                            if highestKernelRisk == .none { highestKernelRisk = .low }
                            possibleRespring = moreRestrictive(possibleRespring, .recommended)
                        } else if name.hasPrefix("sileo_statusbar_colors_") {
                            privilegedCallSeen = true
                            permissions.insert("remote-call")
                            permissions.insert("status-bar-colors")
                            if highestKernelRisk == .none { highestKernelRisk = .low }
                            possibleRespring = moreRestrictive(possibleRespring, .recommended)
                        } else if name.hasPrefix("sileo_island_glow_") {
                            privilegedCallSeen = true
                            permissions.insert("remote-call")
                            permissions.insert("island-glow")
                            if highestKernelRisk == .none { highestKernelRisk = .low }
                            possibleRespring = moreRestrictive(possibleRespring, .recommended)
                        } else if name.hasPrefix("r_pref_") {
                            permissions.insert("configuration")
                        } else if name == "setInterval" {
                            intervalCount += 1; permissions.insert("background-timers")
                            inspectTimerCallback(node, name: name)
                        } else if name == "setTimeout" {
                            timeoutCount += 1; permissions.insert("background-timers")
                            inspectTimerCallback(node, name: name)
                        } else if name == "clearInterval" { clearIntervalCount += 1 }
                        else if name == "clearTimeout" { clearTimeoutCount += 1 }
                    } else if ["eval", "Function"].contains(name) {
                        // Already reported above.
                    } else if ["require", "importScripts", "load", "read", "write", "kread", "kwrite", "kernel_read", "kernel_write", "system", "popen", "execSync"].contains(name) {
                        add(.medium, "Unsupported API", "API is not provided by this runtime", "\(name) is not part of Sileo-lite's Lara/QuickLoader bridge. Calls fail at runtime rather than silently succeeding.", node: node, rule: "js.unsupported-api")
                        permissions.insert("unavailable:\(name)")
                    } else if !standardGlobals.contains(name) && !declared.contains(name) && name != "undefined" {
                        add(.medium, "API surface", "Unknown function call", "\(name) is neither a declared function nor a known runtime/built-in API. It may be unsupported or hidden by dynamic code.", node: node, confidence: .medium, rule: "js.unknown-function")
                    }
                } else if calleeType == "MemberExpression" {
                    if let root = rootIdentifier(callee) {
                        let unsafeRoots: Set<String> = ["process", "require", "module", "exports", "document", "window", "application", "NativeBridge", "bridge"]
                        if unsafeRoots.contains(root) {
                            let property = (callee["property"] as? [String: Any])?["name"] as? String ?? ""
                            add(root == "window" ? .low : .medium, "Host objects", "Access to non-package host object", "\(root).\(property) is outside the documented mock/runtime API. It is not available in the app-local sandbox.", node: node, rule: "js.host-object")
                            if root == "process" { permissions.insert("unavailable:process") }
                        } else if root == "console" {
                            // Console output is benign and mirrored to the structured log.
                        } else if root == "globalThis" || root == "global" {
                            let property = (callee["property"] as? [String: Any])?["name"] as? String ?? ""
                            if recognizedName(property) == nil {
                                add(.low, "Dynamic dispatch", "Indirect global invocation", "Call through \(root).\(property) bypasses direct API checks.", node: node, confidence: .medium, rule: "js.indirect-global")
                                analysisIncomplete = true
                            }
                        }
                    }
                    if let property = callee["property"] as? [String: Any], (callee["computed"] as? Bool) == true,
                       let name = literalString(property), !knownRuntimeAPIs.contains(name) && name == "eval" {
                        add(.critical, "Dynamic code", "Indirect eval", "A computed eval reference can execute dynamically assembled code.", node: node, rule: "js.dynamic-eval")
                    }
                }
            default:
                break
            }

            for (key, value) in node where key != "loc" && key != "range" {
                if let child = value as? [String: Any] { visit(child, childContext) }
                if let list = value as? [[String: Any]] { list.forEach { visit($0, childContext) } }
            }
        }

        func inspectSelector(_ selector: String, node: [String: Any]) {
            let lower = selector.lowercased()
            let power = ["respring", "reboot", "shutdown", "poweroff", "restart", "sbreloadspringboard"]
            let process = ["posix_spawn", "execve", "fork", "system:", "popen", "kill(", "launchd", "terminate", "killprocess", "sendsignal"]
            let kernel = ["mach_vm_", "kernel", "kern_", "ioservice", "physicalmemory", "setuid"]
            if power.contains(where: { lower.contains($0) }) {
                add(.high, "System control", "Potential restart or power operation", "Objective-C selector '\(selector)' may request a respring, restart, or shutdown. It requires explicit user consent and is never automatic.", node: node, confidence: .medium, rule: "js.power-selector")
            } else if process.contains(where: { lower.contains($0) }) {
                add(.high, "Process control", "Potential process or command execution", "Objective-C selector '\(selector)' targets process management/execution in SpringBoard. Review is required.", node: node, confidence: .medium, rule: "js.process-selector")
            } else if kernel.contains(where: { lower.contains($0) }) {
                add(.high, "Kernel surface", "Selector suggests kernel-level access", "Objective-C selector '\(selector)' mentions kernel/IOService internals. Static review cannot establish safety.", node: node, confidence: .medium, rule: "js.kernel-selector")
                analysisIncomplete = true
            }
        }
        func inspectTimerCallback(_ node: [String: Any], name: String) {
            let args = argumentNodes(node)
            guard let callback = args.first, ["FunctionExpression", "ArrowFunctionExpression"].contains(callback["type"] as? String ?? "") else { return }
            if containsPrivilegedCall(callback as Any) && !callbackIsGuarded(callback) {
                add(.medium, "Callbacks", "Privileged timer callback without try/catch", "\(name) callback calls a privileged bridge function without a try/catch block. An exception leaves the callback without a controlled cleanup path.", node: node, confidence: .high, rule: "js.timer-callback")
            }
        }

        visit(parseResult.ast, Context())

        if intervalCount > 0 && clearIntervalCount == 0 {
            add(.medium, "Lifecycle", "Interval timers are never cleared", "The script creates setInterval but never calls clearInterval. Its timers remain registered until the tweak runtime is stopped.", confidence: .high, rule: "js.timer-leak")
        }
        if timeoutCount > 0 && clearTimeoutCount == 0 {
            add(.low, "Lifecycle", "Timeouts are not cleared", "One-shot timers were created without clearTimeout. This is common, but pending callbacks can still run after a logical stop.", confidence: .medium, rule: "js.timeout-leak")
        }
        if analysisIncomplete {
            report.staticStatus = "Incomplete (dynamic behavior)"
            add(.medium, "Confidence", "Static coverage is incomplete", "Opaque selector names or dynamic invocation prevent a complete call graph. Missing findings do not imply safety.", confidence: .high, rule: "js.incomplete-analysis")
        } else {
            report.staticStatus = "Complete"
        }

        // Ensure a deterministic order (most severe first) and de-duplicate by rule + line.
        findings.sort { lhs, rhs in
            if lhs.severity != rhs.severity { return lhs.severity > rhs.severity }
            if lhs.ruleID != rhs.ruleID { return lhs.ruleID < rhs.ruleID }
            return (lhs.line ?? 0) < (rhs.line ?? 0)
        }

        var seen = Set<String>()
        findings = findings.filter { finding in seen.insert("\(finding.ruleID)#\(finding.line ?? -1)#\(finding.title)").inserted }
        let score = score(findings)
        report.findings = findings
        report.detectedAPIs = detectedAPIs.sorted()
        report.requiredPermissions = permissions.sorted()
        report.potentialRespring = possibleRespring
        report.kernelRisk = highestKernelRisk
        report.compatibilityScore = score.compatibility
        report.securityScore = score.security
        report.confidence = analysisIncomplete ? .medium : .high
        if findings.contains(where: { $0.severity == .critical }) {
            report.trust = .blocked
        } else if findings.contains(where: { $0.severity == .high }) {
            report.trust = .suspicious
        } else {
            report.trust = .unknown
        }
        report.summary = findings.isEmpty
            ? "No high-risk API pattern was identified by static analysis. This is not a guarantee of safety."
            : "\(findings.filter { $0.severity >= .medium }.count) medium-or-higher finding(s); review the evidence before installing."
        return report
    }

    private static func recognizedName(_ name: String) -> String? {
        if knownRuntimeAPIs.contains(name) || standardGlobals.contains(name) { return name }
        return nil
    }

    private static func isAlwaysTrue(_ node: [String: Any]) -> Bool {
        guard node["type"] as? String == "Literal" else { return false }
        if let value = node["value"] as? Bool { return value }
        if let value = node["value"] as? NSNumber { return value.doubleValue != 0 }
        if let value = node["value"] as? String { return !value.isEmpty }
        return false
    }

    private static func moreRestrictive(_ lhs: RespringNeed, _ rhs: RespringNeed) -> RespringNeed {
        let order: [RespringNeed: Int] = [.none: 0, .unknown: 1, .recommended: 2, .required: 3, .rebootRequired: 4]
        return (order[lhs] ?? 0) >= (order[rhs] ?? 0) ? lhs : rhs
    }

    private static func score(_ findings: [SecurityFinding]) -> (security: Int, compatibility: Int) {
        var security = 100
        var compatibility = 100
        for finding in findings {
            switch finding.severity {
            case .critical: security -= 60; compatibility -= 50
            case .high: security -= 28; compatibility -= 24
            case .medium: security -= 10; compatibility -= 8
            case .low: security -= 3; compatibility -= 2
            case .info: security -= 1
            }
        }
        return (max(0, min(100, security)), max(0, min(100, compatibility)))
    }

    private static func declaredFunctions(in ast: [String: Any]) -> Set<String> {
        var names = Set<String>()
        func walk(_ value: Any) {
            guard let node = value as? [String: Any] else {
                if let list = value as? [[String: Any]] { list.forEach(walk) }
                return
            }
            let type = node["type"] as? String ?? ""
            if type == "FunctionDeclaration", let name = (node["id"] as? [String: Any])?["name"] as? String {
                names.insert(name)
            }
            if type == "VariableDeclarator", let id = node["id"] as? [String: Any], let name = id["name"] as? String,
               let initializer = node["init"] as? [String: Any],
               ["FunctionExpression", "ArrowFunctionExpression"].contains(initializer["type"] as? String ?? "") {
                names.insert(name)
            }
            if type == "AssignmentExpression", let left = node["left"] as? [String: Any], let name = left["name"] as? String,
               let right = node["right"] as? [String: Any],
               ["FunctionExpression", "ArrowFunctionExpression"].contains(right["type"] as? String ?? "") {
                names.insert(name)
            }
            for (key, value) in node where key != "loc" && key != "range" { walk(value) }
        }
        walk(ast)
        return names
    }
}
