# Windows MCP stdio in AppContainer · local review for openai/codex#64173

[Issue](https://github.com/openai/codex/issues/64173) · [source snapshot](https://github.com/openai/codex/tree/ad29dc197acc3e38c27f01969b6826214825e188) · [contribution policy](https://github.com/openai/codex/blob/main/docs/contributing.md)

## Fix

The Windows host opens the client ends of its three local MCP pipes before handing them to the child. In the observed AppContainer context a descriptor limited to SYSTEM and OWNER RIGHTS rejected that open with Windows error 5. The patch grants access to the exact package SID from the effective token. A thread token takes precedence and only ERROR_NO_TOKEN on thread open permits a process-token fallback. Errors reading the token fail closed.

The input client uses FILE_GENERIC_READ. The two output clients request write data, read and write attributes, and synchronize (0x00100182). Ordinary output clients keep their existing behavior. The grant targets a package SID, which may be shared by multiple processes. It cannot authenticate an individual process.

## Scope and evidence

- The patch changes windows.rs and windows_tests.rs only. The current manifest already enables Win32_System_Threading. The two resulting files match the earlier tested build byte for byte. Forward and reverse application were checked against the Git blobs in upstream.json. The complete upstream snapshot has not been built.
- The previous Windows test binary was run again with the local_stdio_io::windows::tests filter. Ten tests passed and one same-process mode diagnostic was ignored. The earlier isolated App Server test exchanged initialize, tools/list and tools/call in normal and PIPE_NOWAIT modes.
- capacity-run.json contains a fresh Windows run of the MXC fixture. At both limits (1 and 2), all six second-server attempts per limit were denied with code 5. With explicit test-only server rights they returned 231 at limit 1 and succeeded at limit 2. Each original channel transferred a test frame. These are disposable pipes within one process.
- results.json preserves the earlier separate two-profile fixture, including its **HOLD**. An unrelated AppContainer was denied on all three endpoints and the intended SID could open each. A request explicitly adding bit 0x4 produced the bit on a client handle, contrary to that fixture's expected denial. Do not treat this as proof of the ability to create another server instance. The capacity matrix measures that operation separately. Neither fixture proves protection after the last instance closes.

## Reproduction on a disposable Windows checkout

From the repository root, with the bundle outside the checkout, run the following in a developer shell. Use a disposable checkout at the snapshot above. Substitute the absolute folder in $review.

```powershell
git apply --check "$review/64173.patch"
git apply "$review/64173.patch"
Push-Location codex-rs
cargo test -p codex-rmcp-client --lib local_stdio_io::windows::tests
Pop-Location
python -I -B "$review/fixtures/capacity.py" codex-rs/rmcp-client/src/local_stdio_io/windows.rs "$myLocalToolchain"
git apply -R --check "$review/64173.patch"
git apply -R "$review/64173.patch"
```

The capacity test runs inside an effective Windows AppContainer and uses temporary copies. Supply your own trusted local JSON compiler settings with "rustc" set to the absolute path of the matching compiler and "args" set to a string array of its linker, dependency search paths and --extern pairs for codex_utils_pty, tokio, uuid, windows_sys and tracing. Use matching build outputs and compiler versions. The runner passes these arguments directly to rustc. No compiled dependencies or host settings are distributed.

The separate fixtures/check_native.py uses MSVC and the Windows SDK at the versions listed in that file. In an ordinary disposable Windows test environment it creates two temporary profiles, grants them access to its own test executable, and attempts cleanup on exit. Its stricter bit-level expectation remains in place. The C source in this bundle uses neutral temporary object labels. The historical two-profile result predates that cosmetic change. No new profiles were created while assembling this review.

This package is for independent review. There is no upstream PR or endorsement associated with it.
