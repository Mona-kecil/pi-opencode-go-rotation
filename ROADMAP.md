# Secure OpenCode Go rotation roadmap

## Product outcome

Pi treats several independent OpenCode Go subscriptions as one local account pool.

Normal operation is automatic:

1. Pi sends a request with the current eligible account.
2. A 429 triggers an OpenCode Go usage check.
3. Confirmed quota exhaustion blocks that account until its reported reset.
4. An ambiguous 429 applies a 5, 15, then 60 minute backoff.
5. Pi retries the request with the next eligible account.
6. Rotation stops when no account is available and reports the earliest recovery time.

The pool is shared by all Pi processes on one machine. Users retain manual commands for setup and diagnosis, but they do not need to select an account during routine work.

## Supported environments

| Environment | Secret backend |
| --- | --- |
| macOS | macOS Keychain |
| Linux and WSL | One mode-`0600` file per account under a mode-`0700` directory |
| Native Windows | Out of scope |

The fork is installed from `github.com/Mona-kecil/pi-opencode-go-rotation`. The original repository remains the `upstream` Git remote.

## Non-negotiable security rules

- API keys never appear in account metadata, exported manifests, notifications, status text, logs, session entries, command arguments, or child-process arguments.
- `/opencode add <name>` collects a key only through a masked TUI component.
- RPC, JSON, and print modes refuse secret entry rather than falling back to visible input.
- `/opencode capture <name>` reads only Pi's persistent `auth.json` credential.
- `OPENCODE_API_KEY` is never imported. When it is the only credential, Pi continues using it as an unmanaged credential.
- macOS Keychain writes pass the secret through stdin to `/usr/bin/security`.
- Linux secret writes are atomic and enforce directory and file permissions on every write.
- Metadata uses stable UUID account IDs. Labels are mutable and never identify secret files.
- If one secret is missing or unreadable, rotation skips it. If none are readable, rotation stops without falling back to another trust boundary.
- Provider scoping is exact: only `opencode-go` requests are affected.

## Target data model

Metadata lives beneath the Pi agent directory in `opencode-rotation/accounts.json`:

```json
{
  "schemaVersion": 2,
  "accounts": [
    {
      "id": "full-uuid",
      "name": "default",
      "createdAt": 1724800000000,
      "importedFromAuth": true
    }
  ],
  "activeAccountId": "full-uuid",
  "backoff": {
    "full-uuid": {
      "level": 1,
      "until": 1724800300000
    }
  },
  "quotaBlockedUntil": {},
  "watchdog": {
    "enabled": false,
    "initialResponseMs": 90000,
    "streamIdleMs": 180000
  }
}
```

The account array defines round-robin order. `activeAccountId` is the shared machine cursor; a second cursor field is unnecessary. Health maps use stable account IDs, so rename and removal never require index remapping.

The secret backend is selected from the local operating system. Backend type and secret-presence state are not exported because they are machine-local facts.

## Runtime and retry contract

The extension preserves Pi's built-in OpenCode Go model catalog and transports.

- The selected key is applied through Pi's runtime credential override.
- Runtime credential application is awaited. Failures are reported and rotation stops.
- The implementation feature-detects the runtime credential API and fails safely if Pi changes it.
- The supported Pi peer range is narrowed to versions verified by integration tests, beginning with the installed `0.84.2` API.
- Provider-level retry remains `0`, allowing extension hooks to observe each 429.
- Agent-level retry remains owned by Pi.
- Every retried provider request re-runs the provider hooks and reapplies the persisted account selection.
- When a quota error is normally classified as non-retryable, the extension rewrites it to a sanitized retryable error only when rotation succeeded. If no account is available, the original terminal error remains terminal.
- The extension never edits Pi settings. It gives a best-effort warning when the configured agent retry budget cannot cover the pool and clearly labels the result when Pi does not expose an effective runtime setting.

## User commands

The fork keeps the upstream `/opencode` command family:

```text
/opencode status
/opencode usage
/opencode add <name>
/opencode capture <name>
/opencode rename <old> <new>
/opencode remove <name-or-number>
/opencode next [--force]
/opencode use <name-or-number> [--force]
/opencode reset
/opencode watchdog status|on|off
/opencode watchdog initial <seconds>
/opencode watchdog stream <seconds>
/opencode export <path>
/opencode import <path>
/opencode events
```

Plain `use` refuses a blocked account. `use --force` clears that account's restriction and activates it. Plain `next` skips unavailable accounts. `next --force` is an explicit diagnostic override.

Routine transient rotation updates the status line without a toast. Confirmed quota exhaustion, watchdog intervention, backend errors, forced overrides, and total pool exhaustion produce notifications.

## Delivery discipline

Every vertical slice uses three independent agent roles:

1. **Test author:** adds one failing production-shaped acceptance test and concise failure evidence.
2. **Executor:** implements the slice without weakening the acceptance contract.
3. **QA:** independently runs the real user path, checks security boundaries, and rejects false-green tests.

Each slice keeps two commits:

1. `test(slice N): add failing <journey>`
2. `feat(slice N): deliver <outcome>`

The contract commit remains red on the slice branch. The implementation commit returns the branch to green before merge. Each agent stages only files it touched and verifies staged paths before committing.

DeepSeek V4 Flash at max reasoning is the default subagent. Sol requires explicit approval before each use.

## Vertical slices

### Slice 1: Adopt the existing Mac credential without breaking Pi

**User outcome**

On a clean pool, restarting Pi automatically imports the persistent OpenCode Go credential as `default`, stores it in macOS Keychain, and successfully completes a DeepSeek request. An environment-only credential is used normally but is not imported.

**Acceptance journey**

1. Start Pi with a temporary agent directory containing a persistent `opencode-go` API key.
2. Load the real extension with an empty pool.
3. Observe a one-time `default` import.
4. Send `opencode-go/deepseek-v4-flash` through a local capture server.
5. Verify the selected key reaches the request once and the response succeeds.
6. Inspect metadata, status, notifications, process arguments, and files; the key appears nowhere.
7. Repeat with only `OPENCODE_API_KEY`; verify no managed account is created and Pi still succeeds with its unmanaged credential.

**Implementation scope**

- Stable account IDs and metadata schema.
- Secret-backend interface and fake backend.
- macOS Keychain backend using stdin.
- Direct, read-only `auth.json` parser.
- One-time auto-import as `default` on startup and reload.
- Awaited, feature-detected runtime credential application.
- Do-no-harm behavior when the managed pool is empty.

**Focused checks**

- Keychain not-found versus access-denied behavior.
- No key in subprocess argv or sanitized errors.
- Metadata mode `0600` and atomic writes.
- Provider scoping.
- No fallback placeholder sent to the network.

**Gate**

This slice is the serial foundation. No parallel implementation branch starts until its interfaces and acceptance path are green.

---

### Slice 2: Use the same secure pool on Linux and WSL

**User outcome**

The same clean-start journey works on WSL and a Linux VPS, using protected per-account secret files instead of Keychain.

**Acceptance journey**

1. Start Pi in a temporary Linux home with a persistent `auth.json` credential.
2. Load the extension and auto-import `default`.
3. Complete a real Pi request through the capture server.
4. Verify the secret directory is `0700`, each secret file is `0600`, and metadata contains no key.
5. Make one secret unreadable and verify it is skipped.
6. Make every managed secret unreadable and verify no runtime key is applied and Pi reports a terminal backend error.

**Implementation scope**

- Linux and WSL secret-file backend.
- Atomic secret writes with parent-directory `fsync` where supported.
- Typed `missing` and `unreadable` results.
- Permission repair on each write.
- Platform selection with native Windows explicitly rejected.

**Focused checks**

- Symlink refusal for the store directory and secret paths.
- Crash cleanup for temporary files.
- No path derived from an account label.
- Concurrent reads during atomic replacement.

**Parallel lane**

After Slice 1, this can run in parallel with Slice 3.

---

### Slice 3: Add and maintain accounts without exposing keys

**User outcome**

The user adds a second subscription through masked input or captures a newly stored Pi credential, then renames, lists, and removes accounts without handling storage files.

**Acceptance journey**

1. Begin with auto-imported `default`.
2. Run `/opencode add work` in the TUI and enter a key through the masked component.
3. Verify the key never renders or enters command/session history.
4. Replace Pi's persistent credential and run `/opencode capture backup`.
5. Verify duplicate capture is rejected without showing key material.
6. Rename and remove an account, then restart Pi and verify the account list persists.

**Implementation scope**

- Reuse and harden the reviewed masked-input component.
- `/opencode add`, `capture`, `rename`, `remove`, and `status`.
- Refuse command-argument secrets in every run mode.
- Duplicate detection by comparing secrets only in memory; no persistent fingerprint file.
- Secret-first add and metadata-first removal with crash-safe reconciliation.

**Focused checks**

- RPC, JSON, and print modes refuse secret entry.
- Multiline and whitespace-bearing secrets are rejected before backend invocation.
- Replacement requires confirmation.
- Keychain or file deletion failure cannot silently corrupt metadata.

**Parallel lane**

After Slice 1, this can run in parallel with Slice 2.

---

### Slice 4: Rotate on confirmed quota and retry with the new account

**User outcome**

A request that exhausts one subscription automatically moves to the next subscription and completes through Pi's built-in retry without losing the conversation.

**Acceptance journey**

1. Configure two independent managed accounts through the production command path.
2. Run a real Pi session against a scripted OpenCode Go server.
3. Return HTTP 429 for account A and a usage response with a quota reset.
4. Verify account A is blocked until that exact reset.
5. Verify runtime credential B is applied before Pi's retry starts.
6. Verify the retried request carries B and succeeds.
7. Start a second Pi process and verify it observes the shared block and cursor before its next request.
8. Resolve a delayed stale usage response from the first process and verify it cannot overwrite newer pool state.

**Implementation scope**

- Rewire upstream selection and health state from array indexes to stable IDs.
- One shared `activeAccountId` round-robin selector.
- Usage-confirmed quota block with authoritative reset.
- Request decision epochs and stale-response rejection.
- Sanitized retryable error rewrite only after successful rotation.
- Await runtime key application before returning from hooks.
- Best-effort retry-budget warning; never change settings.

**Focused checks**

- `after_provider_response` and `message_end` cannot rotate twice.
- Provider retry remains zero in the integration harness.
- All state mutations occur under the cross-process lock.
- Fixed-window quota errors become retryable only when another account is ready.
- Non-OpenCode providers remain untouched.

**Parallel lane**

This starts after Slice 3. Slice 7 may proceed concurrently once Slices 2 and 3 are green.

---

### Slice 5: Back off ambiguous limits and stop cleanly

**User outcome**

Ambiguous 429s do not permanently sideline an account or cause infinite rotation. Repeated ambiguous failures back off for 5, 15, then 60 minutes. If every account is unavailable, Pi stops and reports the earliest recovery.

**Acceptance journey**

1. Configure three accounts and a deterministic clock.
2. Make account A return an ambiguous 429; verify a five-minute backoff and rotation to B.
3. Allow A to recover, then fail it again; verify 15 minutes.
4. Repeat and verify the 60-minute cap.
5. Mark every account unavailable and retry.
6. Verify no restriction is cleared, no account is retried, and one warning reports the earliest recovery.
7. Advance past that deadline and verify the pool resumes automatically.
8. Verify a successful request resets that account's transient escalation.

**Implementation scope**

- Per-account backoff level and absolute deadline.
- Shared round-robin eligibility selector for quota and backoff.
- No automatic clearing when all accounts are unavailable.
- Deduplicated exhaustion notification.
- `use` and `next` diagnostic behavior with explicit `--force` override.

**Focused checks**

- Concurrent failures cannot lose escalation updates.
- Confirmed quota blocks always outrank transient backoff.
- Removal leaves unrelated health state unchanged.
- Force clears only the selected account's restriction and always warns.

**Parallel lane**

After Slice 4, this runs in parallel with Slice 6.

---

### Slice 6: Recover silent stalls without making the watchdog intrusive

**User outcome**

The watchdog is disabled by default. When enabled, it recovers a silent initial request after 90 seconds and a stalled stream after 180 seconds, then lets Pi retry with another eligible account.

**Acceptance journey**

1. With defaults, run a silent request for more than 180 seconds; verify no timer-driven abort or rotation.
2. Enable the watchdog.
3. Stall before response headers; verify one intervention at 90 seconds.
4. Start another request, return headers, then stall the stream; verify one intervention after 180 seconds of stream inactivity.
5. Verify the abort is rewritten into a retryable timeout only when rotation succeeds.
6. Verify a prior 429 rotation and its matching watchdog event cannot rotate twice.
7. Disable the watchdog and verify timers and status are cleared.

**Implementation scope**

- Default disabled.
- Separate initial-response and stream-idle thresholds.
- Phase-specific timer rearming.
- Integration with shared eligibility and all-unavailable behavior.
- `/opencode watchdog` controls and event history.
- Important watchdog interventions notify the user.

**Focused checks**

- Legitimate stream activity resets only the stream timer.
- Shutdown, reload, and agent settlement clear timers.
- No timers are created while disabled.
- Watchdog cannot affect another provider.

**Parallel lane**

After Slice 4, this runs in parallel with Slice 5.

---

### Slice 7: Move metadata between machines without moving secrets

**User outcome**

The user exports account names and settings from the Mac, imports them on WSL or the VPS, and sees exactly which accounts still need local secrets.

**Acceptance journey**

1. Export a configured Mac pool.
2. Scan the exported bytes for every source key; none appear.
3. Import the manifest into a clean Linux store.
4. Verify every imported account is marked `missing-secret` and excluded from rotation.
5. Capture or add one local secret and verify that account becomes eligible.
6. Re-import the same manifest and verify the local secret is preserved.
7. Verify duplicate names and IDs merge deterministically without overwriting secrets.

**Implementation scope**

- Versioned, secret-free manifest.
- `/opencode export` and `import`.
- Stable-ID merge rules.
- Missing-secret status and remediation.
- No backend type, secret status, fingerprint, machine path, or active secret in exported data.

**Focused checks**

- Import refuses malformed and secret-shaped fields.
- Export destination is written atomically with `0600` permissions.
- Import cannot activate an account without a readable local secret.
- Existing local secrets always win over imported metadata.

**Parallel lane**

This starts after Slices 2 and 3 and may run concurrently with Slices 4 through 6.

---

### Slice 8: Ship and prove the fork on all target machines

**User outcome**

The fork installs reproducibly from GitHub, passes on macOS and Linux, replaces the disabled manual extension without conflict, and has a clear rollback path.

**Acceptance journey**

1. Pack or install the fork from a pinned Git commit in a clean temporary Pi agent directory.
2. Verify Pi discovers the extension and preserves its built-in OpenCode Go models.
3. Complete the first-import, add-account, confirmed-quota rotation, retry, exhaustion, and watchdog-off paths.
4. Disable the extension and restart Pi.
5. Verify Pi returns to its normal `auth.json` or environment credential chain.
6. Verify no extension-owned runtime key survives process shutdown.

**Implementation scope**

- Git-install entry point that works without unpublished build output.
- CI matrix for Node 22 and 24 on Ubuntu and macOS.
- Typecheck, tests, build, package-content audit, and install smoke.
- README setup, security model, retry requirements, troubleshooting, and rollback.
- Explicit warning that the old manual extension and the fork cannot run together.
- Release pinned to a reviewed commit.

**Proof artifacts**

- Test and typecheck output.
- Linux permission audit.
- macOS Keychain smoke test with cleanup.
- Real Pi retry-ordering capture showing account A then account B.
- Secret scan over metadata, exports, logs, and package contents.
- Self-contained HTML user-flow explanation generated after implementation.

## Dependency graph

```text
Slice 1: secure Mac auto-import and request
   ├── Slice 2: Linux/WSL backend ──────────────┐
   └── Slice 3: masked account management ──────┼── Slice 7: metadata transfer
                         │                       │
                         └── Slice 4: quota rotation and real Pi retry
                                  ├── Slice 5: transient backoff and exhaustion
                                  └── Slice 6: optional watchdog
                                               │
Slices 2 through 7 ─────────────────────────────┴── Slice 8: release proof
```

## Parallel execution plan

### Foundation phase

Run Slice 1 alone. It fixes the highest-risk behavior: an extension must never break the credential Pi already has.

### Parallel phase A

After Slice 1:

- **Lane A:** Slice 2, Linux and WSL backend.
- **Lane B:** Slice 3, masked account management.

Each lane uses its own worktree and slice branch.

### Parallel phase B

After Slice 3:

- **Lane C:** Slice 4, confirmed quota and real Pi retry.

After Slices 2 and 3:

- **Lane D:** Slice 7, secret-free transfer.

These lanes touch different primary modules. The integration owner resolves shared type changes before executors start.

### Parallel phase C

After Slice 4:

- **Lane C1:** Slice 5, backoff and exhaustion.
- **Lane C2:** Slice 6, watchdog.

Both consume the shared selector from Slice 4. They should not independently alter its contract.

### Release phase

Merge Slices 2 through 7 into the integration branch, run independent QA, then execute Slice 8.

## Agent assignment template

For each slice:

```text
Test-author agent
  Input: user outcome, acceptance journey, current integration SHA
  Output: one failing acceptance test, concise failure evidence, contract commit

Executor agent
  Input: contract commit and implementation constraints
  Output: implementation, focused risk tests only, green acceptance path, implementation commit

QA agent
  Input: user outcome and both commits, without executor rationale
  Output: independent production-path result, security review, rejection or approval
```

Agents never share a dirty working tree. Each receives a dedicated Git worktree rooted at the same integration commit. No agent merges its own work.

## Roadmap gates

A slice is complete only when:

- The contract commit fails for the intended missing behavior.
- The implementation commit makes that same acceptance journey pass.
- Existing tests, typecheck, and build pass.
- QA verifies the real user path independently.
- Security scans contain no credentials, private prompts, home paths, or real session history.
- The staged path list contains only files touched for the slice.
- The integration branch is green after merge.

## Out of scope

- Native Windows credential storage.
- Automatic cloud synchronization of secrets.
- Proactive usage polling before normal requests.
- Automatic selection by remaining quota.
- Per-session or per-project account pinning.
- Automatic retry loops owned by the extension.
- Silent changes to Pi retry settings.
- Automatic migration of an unknown legacy plaintext key file. A detected legacy file should stop with explicit guidance rather than be rewritten or deleted without approval.
