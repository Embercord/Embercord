# Embercord native plugin ABI 1

Native custom packages contain `plugin.json` and a Windows x64 Rust `plugin.dll`. Native code
executes inside Phoenix with its privileges. ABI 1 exposes lifecycle callbacks, private settings
and an optional privacy check. It provides no message, composer, network or GPUI event hooks.

Build the example with `./examples/native-settings/build-package.ps1`. It prints the package folder.
The desktop runtime loads packages only in builds with `native-development-hooks`. In such a build,
import that folder through Embercord Setup, then refresh the in-client Embercord page. Imports and
updates start disabled. Enable the package and edit its greeting setting to exercise its lifecycle.
The example keeps the greeting only in memory and exports test counters. It does not send messages,
write logs, create a window, install hooks or start threads/processes.

A manifest has `id`, `name`, `version`, `api_version: 1`, `architecture: "windows-x86_64"`,
`sha256` (64 hex digits of plugin.dll), `license`, and optional `description`, `options`, `defaults`.
IDs use lowercase letters, digits and interior hyphens. Bundled catalog IDs cannot be replaced.
Option records use `{ "key": "greeting", "kind": "string", "description": "Greeting", "sensitive": false }`.
Kinds for typed defaults are `boolean`, `string`, `number`, `json`. Unknown default keys and wrong
value types are rejected. Missing simple defaults become false, empty string or zero. Import merges
new default keys while retaining existing personal values. Structured JSON values are retained.
The current settings UI edits scalar strings, numbers and booleans. Sensitive values stay private.

Export `embercord_plugin_v1` with the C ABI. It returns a process-lifetime immutable `PluginV1`.
Use `crates/plugin-api` for the exact `#[repr(C)]` structs. Set struct_size to the Rust type's size
and api_version to ABI_VERSION. `initialize` and `shutdown` must be present. `settings_changed` is
optional. No Rust allocation, String, Vec, reference, panic or exception crosses the DLL boundary.
Callbacks must contain their own panics and return promptly. Lifecycle callbacks are serialized,
may execute on different host threads, and run outside the settings-model/runtime mutexes.

Use the unsafe `HostV1::from_raw` and `PluginV1::from_raw` helpers before borrowing a complete
incoming ABI value. They reject null/misaligned pointers, inspect the initialized size word, read
the version only when at least eight bytes are declared, and require ABI 1 plus the full expected
struct size before forming a reference. On Windows x64, HostV1 is 24 bytes/alignment 8 and PluginV1
is 32 bytes/alignment 8. Both start with u32 size at offset 0 and u32 version at offset 4.
These checks inspect only the declared layout. The unsafe caller must guarantee a readable,
initialized size word, a readable initialized version word when size is at least eight, and a
complete valid immutable value for the borrow's lifetime when the header declares compatibility.
Function-pointer representations must be valid. Callback code must stay mapped when called.
The plugin descriptor helper checks its header. The host must still require initialize/shutdown.
Do not form a full struct reference or copy a full struct before these checks.

`initialize(host)` returns zero on success. The host/context pointers stay valid for the process
lifetime. `host.settings_json(context, buffer, capacity)` returns the required JSON byte length,
without a trailing NUL. It copies only when capacity is sufficient and buffer is non-null. Query
length, allocate in the plugin, then read. Retry if the settings grew. This callback is thread safe
and can be called during initialize, settings_changed or shutdown. Settings JSON is an object of
this plugin's preferences. The plugin owns its output buffer.
Insufficient capacity or a null output pointer leaves the output untouched. The output must be
writable for its stated capacity, must not overlap host storage, and receives exactly the returned
length when capacity suffices. The plugin retains ownership of copied bytes independently of later
host snapshot changes. Length query and copy are separate snapshots, so callers must handle growth.

On a successful enable, the runtime calls initialize once. Changed settings update the host snapshot
before settings_changed. If that callback is absent, the UI states that re-enable/restart is needed.
Disable invokes shutdown once. Shutdown must stop feature behavior and release plugin-owned hooks,
callbacks and workers synchronously. Failed initialization also invokes shutdown, and is not retried
until an explicit disable/re-enable. The plugin must therefore make shutdown safe after partial init.
Shutdown is not invoked under the Windows loader lock or during process termination.

## Optional reports

Use `embercord_plugin_api::privacy` only for existing optional reports. The check applies only
to cooperating callers. It adds no telemetry, grants no consent to collect data and provides no
transport. Keep normal application operations out of the report queue.

`HostWithPrivacyV1` keeps the 24-byte `HostV1` prefix and appends `check_report` at offset 24
on Windows x64. The host advertises 32 bytes in `base.struct_size` and keeps ABI version 1.
Pass the original pointer from `initialize` to `OptionalReport::may_continue` on each attempt.
It checks the version and size before calling the extension with just the host context and a
numeric kind. Only `1` means no veto for this attempt. A missing extension or callback vetoes
the report. Never cache the answer.

The host checks the saved NoTrack policy each time. It vetoes reports until initialization succeeds,
when the package is disabled, during shutdown or if policy is unavailable. Metrics, crashes,
Sentry and unknown kinds are always vetoed. With `disableAnalytics` on, `allowBadgeTracking`
can exempt only verified game launches, game heartbeats and outgoing stream joins, starts or
ends. Use `Analytics` for incoming streams, other analytics and inseparable batches.

Implement `PendingReport` and call `ReportSender::new(host, limit)` with the original pointer.
`enqueue` checks the item's kind before queueing it. `flush` checks again before each delivery,
including retries. Build the request inside the delivery callback. An error leaves the item
first in line for the next `flush`. The sender calls `cancel` once for each vetoed item or
item rejected because the queue is full. Drop the sender at shutdown to cancel remaining items.
In `cancel`, finish local bookkeeping without requeueing or recording success.

## Package lifetime and validation

DLLs, their descriptors, and host contexts are pinned until Phoenix exits. Disable does not unload
the DLL. Replacement of a mapped package fails before changing package/settings. Exit Phoenix to
update it. This preserves the lifetime of any native callback addresses. Dependencies are searched
only beside the DLL and in System32. The importer copies the two package members only, so third-party
non-system DLL dependencies must be statically linked. No persistent runtime helper is installed.

The importer validates metadata, bounded file sizes, PE architecture/DLL marker and SHA-256 before
copying or loading. Paths with symlinks or Windows reparse points are rejected. The checksum detects
corruption but cannot establish publisher identity. Import stages a package and rolls back if
profile saving fails. Custom settings live under `%APPDATA%/Embercord`, outside program installs and
shareable preference exports. The runtime revalidates packages before loading.

## Offline tests

Both tests load the example DLL using synthetic preferences. The lifecycle test checks initial
and changed settings, single shutdown, re-enable, replacement rejection and failure cleanup.
The sender test calls `embercord_example_reports` with nine synthetic markers. A TCP receiver
on `127.0.0.1` checks which markers arrive under each policy, including when the badge
exception is revoked before a retry. The test also checks cancellation counts.

```powershell
./examples/native-settings/build-package.ps1
$env:EMBERCORD_TEST_PLUGIN_DLL = (Resolve-Path target/native-example/release/embercord_example_settings.dll).Path
cargo test -p embercord-desktop --profile dev-fast --offline native_example_lifecycle -- --ignored
cargo test -p embercord-desktop --profile dev-fast --offline native_example_report_sender -- --ignored
```

Each test pins the DLL until its process exits. These tests cover the example and host ABI only.
