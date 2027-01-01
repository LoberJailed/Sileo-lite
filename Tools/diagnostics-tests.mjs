import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import vm from 'node:vm';

const root = new URL('../', import.meta.url);
const engine = await readFile(new URL('Sileo-lite/Engine/lara/views/tweaks/cyanide/tools/JSTweakEngine.swift', root), 'utf8');
test('actual Swift wrapper classifies stages with stub transport, not an iOS test', async () => {
  const begin = engine.indexOf('    private func remoteMsgMainDiagnostic(');
  const end = engine.indexOf('    private func remoteMsg(selName:', begin);
  assert.ok(begin > 0 && end > begin);
  const method = engine.slice(begin, end);
  const harness = `
import Foundation
let cyRemoteLock = NSRecursiveLock()
final class RemoteCall {
    var mode = 0
    var value: UInt64 = 0
    var calls = 0
    func doSync(onMainThread block: () -> Bool) -> Bool {
        if mode == 1 { return false }
        let result = block()
        return mode == 2 ? false : result
    }
}
func remote_msg(_ proc: RemoteCall, _ target: UInt64, _ selector: UInt64,
                _ a: UInt64, _ b: UInt64, _ c: UInt64, _ d: UInt64) -> UInt64 {
    proc.calls += 1
    return proc.value
}
final class Fixture {
    let proc = RemoteCall()
    var available = true
    var selector: UInt64 = 1
    func activeRemote() -> (RemoteCall, UInt64)? { available ? (proc, 0) : nil }
    func remoteSelector(_ proc: RemoteCall, _ name: String) -> UInt64 { selector }
    func hexString(_ value: UInt64) -> String { "0x" + String(value, radix: 16) }
${method}
    func run(_ target: UInt64 = 1) -> [String: Any] {
        let data = remoteMsgMainDiagnostic(selName: "subviews", target: target, args: []).data(using: .utf8)!
        return try! JSONSerialization.jsonObject(with: data) as! [String: Any]
    }
}
func expect(_ condition: Bool, _ message: String) { if !condition { fatalError(message) } }
let f = Fixture()
expect(f.run(0)["status"] as? String == "invalid_target", "invalid target")
f.available = false
expect(f.run()["status"] as? String == "remote_unavailable", "inactive remote")
f.available = true; f.selector = 0
expect(f.run()["status"] as? String == "selector_unavailable", "missing selector")
f.selector = 1; f.proc.mode = 1
var r = f.run()
expect(r["status"] as? String == "callback_not_entered", "callback not entered")
expect(r["callbackEntered"] as? Bool == false, "entry flag")
expect(f.proc.calls == 0, "preflight must not invoke remote_msg")
f.proc.mode = 2
r = f.run()
expect(r["status"] as? String == "sync_failed_after_callback", "post callback failure")
expect(r["callbackReturned"] as? Bool == true, "return flag")
expect(r["syncOK"] as? Bool == false, "sync flag")
f.proc.mode = 0
r = f.run()
expect(r["status"] as? String == "wrapper_completed_zero_unverified", "zero must remain unverified")
expect(r["transportVerified"] as? Bool == false, "never assert transport success")
f.proc.value = UInt64.max
r = f.run()
expect(r["value"] as? String == "0xffffffffffffffff", "64-bit result remains a string")
expect(r["status"] as? String == "wrapper_completed_nonzero_unverified", "nonzero status")
print("PASS native wrapper-stage tests (stub transport, not iOS)")
`;
  const temp = await mkdtemp(resolve(process.env.LOCALAPPDATA ? resolve(process.env.LOCALAPPDATA, 'Temp/opencode') : tmpdir(), 'sileo-diag-'));
  await writeFile(resolve(temp, 'main.swift'), harness);
  const exe = resolve(temp, process.platform === 'win32' ? 'check.exe' : 'check');
  const build = spawnSync('swiftc', [resolve(temp, 'main.swift'), '-o', exe], { encoding: 'utf8', timeout: 120000 });
  assert.equal(build.status, 0, build.stderr || String(build.error));
  const run = spawnSync(exe, [], { encoding: 'utf8', timeout: 15000 });
  assert.equal(run.status, 0, run.stderr || String(run.error));
  assert.match(run.stdout, /PASS native wrapper-stage tests/);
});

test('sandbox mock records calls without claiming callback or transport success', async () => {
  const source = await readFile(new URL('Sileo-lite/Core/TweakSandbox.swift', root), 'utf8');
  const match = source.match(/        function r_msg2_main_diagnostic\([^]*?\n        \}/);
  assert.ok(match);
  const calls = [];
  const ctx = vm.createContext({ __record: (...args) => calls.push(args) });
  vm.runInContext(match[0], ctx);
  const result = JSON.parse(vm.runInContext("r_msg2_main_diagnostic('0x1000', 'subviews', 0, 0, 0, 0)", ctx));
  assert.deepEqual(calls, [['r_msg2_main_diagnostic', 'subviews']]);
  assert.deepEqual(result, { schema: 1, status: 'sandbox_mock_unavailable', callbackEntered: false,
    callbackReturned: false, syncOK: false, value: '0x0', transportVerified: false });
});

test('analyzer source registers diagnostics in existing privileged RemoteCall branch', async () => {
  const source = await readFile(new URL('Sileo-lite/Core/SecurityAnalyzer.swift', root), 'utf8');
  assert.match(source, /"r_msg2", "r_msg2_main", "r_msg2_main_diagnostic"/);
  assert.match(source, /else if name == "r_msg2" \|\| name == "r_msg2_main" \|\| name == "r_msg2_main_diagnostic" \{\s+privilegedCallSeen = true\s+permissions.insert\("remote-call"\)/);
  assert.match(engine, /install\("r_msg2_main_diagnostic", rMsgMainDiagnostic, in: ctx\)/);
});
