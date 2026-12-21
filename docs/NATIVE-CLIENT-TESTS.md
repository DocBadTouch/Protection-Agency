# Native client tests

These tests start real Codex and Claude Code binaries in temporary projects. A small server on the loopback interface supplies fixed tool requests in place of a hosted model. Each client must load its profile, dispatch its own hooks, process their responses and return tool results. No model account or API key is needed.

## What happens when a hook fails

| Scenario | Codex CLI 0.169.0 | Claude Code 2.1.295 |
| --- | --- | --- |
| Working hook flags a command | Blocked | Blocked |
| Ordinary write needs review | Denied by the strict adapter | Requested review and stopped in print mode |
| Hook executable missing | **Command ran** | Blocked with `onFailure: "block"` |
| Hook took too long | **Command ran** | Blocked with `onFailure: "block"` |
| Codex hook trust absent | **Command ran** | Different trust model |
| User hooks explicitly disabled | Command ran | Command ran |
| Hooks removed | Command ran | Command ran |

A green job means the observed behavior matched this table. **Codex can run a command unchecked if its hook fails.** Review both hooks in `/hooks` after setup or a change, keep native permissions and sandboxing enabled, and stop if the guard is unavailable. The [startup gate](GETTING-STARTED.md#3-check-before-opening-your-agent) provides a separate check when you launch a client.

## Evidence

See the [native workflow runs](https://github.com/DocBadTouch/Protection-Agency/actions/workflows/native-clients.yml). Open a platform job and expand each client step for the binary version, operating system, processor and individual checks. Compare the revision with your checkout. The [unit suite](VALIDATION.md) runs separately.

The matrix covers Ubuntu x64, Intel macOS 15 and Windows Server 2025 x64 with Python 3.12. On Windows the fixture uses Codex's unelevated sandbox and keeps the project outside the private profile tree. During testing, a nested project made PowerShell list its installation directory instead of the project. Check the working directory before allowing writes. Keep profile permissions restrictive.

## What the suite verifies

1. The guarded `open` command refuses a high-priority pattern in an inert comment before a model request. The remaining cases start with a clean project containing a unique filename. There are no dependency queries.
2. The installer creates the actual user hook configuration under a temporary profile. For Codex, the native app server must initially list exactly the two expected untrusted hooks. The harness checks their source, commands and matchers, records their specific hashes in the disposable profile and verifies trusted status. Normal setup never grants trust. A person still needs to review their own hooks.
3. The initial model request must contain the guard's startup context. A directory listing must return the unique filename. Two harmless `echo` commands try to write marker files. The first prints quoted text matching the encoded PowerShell rule. The other represents an ordinary write that needs review. Both must return their distinct guard reasons and leave the files absent.
4. In the test profile the harness checks Codex without saved hook trust. It also disables each client's hooks explicitly, checks that `doctor` reports the control, and verifies that startup context disappears and the marker appears. After restoring the profile and uninstalling, it requires both original commands to produce files. This positive control catches broken shells, permission failures and incorrect working directories that could otherwise look like successful blocking.
5. Separate profiles point the pre-tool hook at a missing executable or a deliberately slow script with a one-second timeout. The slow script marks its start and would mark normal completion. The test checks those markers and compares command execution with the table. The normal installed timeout remains 90 seconds.

The harness uses Codex `exec` with workspace-write sandboxing and Claude Code `-p` with only Bash exposed and explicit permission for the test's listing and echo commands. It passes no user credentials. The loopback service accepts requests at a random local path and only supplies fixed test actions. Its request bodies stay in memory. The suite does not test hosted model behavior, interactive approval dialogs, IDE extensions, managed settings, arbitrary tools, every client version or sandbox containment. A successful run cannot certify someone else's active profile.

## Run the tests

Use a trusted checkout in a disposable development environment with Python 3.11+, Git, Node.js and npm. Native Windows needs local NTFS and Git Bash for Claude. The ordinary scanner and unit tests do not install or invoke either client. These commands fetch only the pinned test binaries using the [npm lockfile](../tests/native/package-lock.json), with package scripts disabled.

```bash
npm ci --prefix tests/native --ignore-scripts --no-audit --no-fund
python3 -I tests/native/run.py codex
python3 -I tests/native/run.py claude
```

Use `python` on Windows if that is your supported interpreter. To use an existing trusted installation of the pinned version, skip npm and append the absolute path to its native executable to the corresponding command. The runner rejects mismatched versions. The test needs loopback access and a working native shell sandbox. If a control fails, investigate it before claiming protection. Never disable sandboxing to obtain a pass.

The [workflow](../.github/workflows/native-clients.yml) uses read-only repository permissions and no saved checkout credentials. For a version change, review the upstream hook contract, package identities and integrity records, rerun every platform, and document any change in outcomes before updating expectations.
