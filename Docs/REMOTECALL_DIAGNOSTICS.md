# RemoteCall diagnostics (Lober26)

This branch adds `r_msg2_main_diagnostic` without changing the legacy bridge or
KRW/RemoteCall backend. It diagnoses the wrapper, not the lower transport.

The six arguments match `r_msg2_main`. The return value is a JSON string with
`schema: 1`, `status`, `callbackEntered`, `callbackReturned`, `syncOK`, a hex
string `value`, and `transportVerified: false`. Early inactive-generation errors
may contain only schema and status. Never convert a pointer to a JS number.

Statuses: invalid_target, remote_unavailable, selector_unavailable,
inactive_generation, callback_not_entered, callback_not_returned,
sync_failed_after_callback, wrapper_completed_zero_unverified,
wrapper_completed_nonzero_unverified, serialization_failed.

A completed wrapper does not prove transport success, genuine nil, or main-thread
identity. In the Terminus path, doSync directly invokes the callback on its chosen
thread. A blocked native call is not interrupted by a JS deadline. No new recovery,
injection, exploit or watchdog mechanism is added. Original risks still apply.

The security analyzer classifies this API exactly like existing RemoteCall APIs;
permissions and dynamic-selector warnings are not bypassed. The install sandbox
records the selector but returns `sandbox_mock_unavailable` with all completion
flags false. This is explicitly a mock and never reports remote success.

## Build

`.github/workflows/remotecall-diagnostics.yml` runs on pushes affecting its own
file or the engine in this branch. It selects the newest installed stable Xcode
on macos-26-intel, keeps dependency revisions from Package.resolved and attempts an
unsigned Release build. SDK/dependency availability may cause a build failure.
Deployment target, bundle ID, runtime backend and signing privileges are unchanged.
Current build number override: 18. The app also contains RemoteCallDiagnosticsBuild.json.

Download the Actions artifact after a successful run. It contains an unsigned IPA,
SHA-256, source commit and logs. A failed run contains logs only, not a working IPA.
No release is published and no signing credentials are required by this workflow.

Signing and installation must use your existing trusted method, preserving required
entitlements. Do not delete a working installation or update iOS just for this test.
Back up first. An unsigned build cannot be installed normally as-is.

## Device check

Disable the old DuoBar KRW Layout Test 0.1.2. Only after installing the patched app,
run the separate DuoBar RemoteCall Diagnostics 0.2.0 package. It reads at most 32
windows at depth one and attempts no drawing or system UI modifications. Reuse
the existing PC Wi-Fi receiver, but set receiverURL/deviceLabel for this separate
package. The receiver URL contains a secret: do not publish it in GitHub.

After a wrapper failure the test stops remote calls, including network reporting;
read Sileo-lite's local logs in that case. Cleanup is not guaranteed. Do not repeatedly
rerun a failed session or force-kill during an active RemoteCall.

Local Windows tests cover JS mocks and the Swift wrapper with a stub transport,
not the full JavaScriptCore ABI or a live iPhone. A successful build is not a device test.
