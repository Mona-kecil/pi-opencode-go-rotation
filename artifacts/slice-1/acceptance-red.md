# Slice 1 acceptance evidence: secure persistent-auth auto-import (red)

Contract commit: `test(slice 1): add failing secure auto-import journey`
(amended: Keychain hygiene and in-place Keychain verification strengthened)

## Test command

```bash
npm test
# focused:
node --experimental-strip-types --test test/slice-1-secure-auto-import.test.ts
```

## Journey shape

Child-process pi journey on macOS with a temporary `PI_CODING_AGENT_DIR`, the
real extension loaded via `pi -e` (source, as pi loads extensions), and a
scripted local OpenCode Go server (base URL redirected through a test-only
provider registration; no network leaves the machine). Synthetic keys only.
Two branches:

1. **Persistent credential** — `auth.json` holds a synthetic `opencode-go`
   key; extension starts with an empty managed pool; a real
   `opencode-go/deepseek-v4-flash` request runs against the scripted server.
2. **Env-only credential** — no `auth.json`; only `OPENCODE_API_KEY`; same
   request. Pi must succeed normally and the managed pool must stay empty.

## Contract details (strengthened)

- Managed metadata lives at `opencode-rotation/accounts.json` under the
  temporary agent dir: schemaVersion 2, exactly one account named `default`,
  origin `auth-json`, and a full-UUID `id`.
- Keychain integration is pinned to the exact extension service
  `pi-opencode-go-rotation`. After import the test parses the managed
  account's full UUID and reads exactly
  `(service=pi-opencode-go-rotation, account=<id>)` via
  `security find-generic-password -w`, asserting in memory that it equals the
  synthetic expected key. The returned value is never printed or recorded —
  this closes the false-green path where metadata claims an account but no
  managed copy exists in the Keychain.
- Keychain cleanup is metadata-driven and do-no-harm: teardown deletes only
  the `(service, accountId)` pairs recorded in this test run's managed
  metadata, always under the exact extension service. It never deletes bare
  UUID accounts, unrelated services, or candidates from a broad keychain
  snapshot (no snapshot is taken). Cleanup runs in `finally` blocks in every
  branch and once more at the outer level across all journey agent dirs.
- Env-only branch: either no metadata file, or a schema-valid metadata file
  with zero accounts, is accepted. In either case there is no managed account
  and no copy of the synthetic key in any file under the agent dir.

## Focused checks and status on current code

| Check | Status today |
| --- | --- |
| Request succeeds once with the adopted credential (server records only an expected-key boolean) | green (harness-proven: exit 0, one request, header match) |
| Persistent auth.json key is adopted as managed account `default` (metadata at `opencode-rotation/accounts.json`, schemaVersion 2, name `default`, origin `auth-json`) | **red** — file never created |
| Managed account `id` is a full UUID and the exact Keychain item `(service=pi-opencode-go-rotation, account=<id>)` holds the synthetic key (in-memory compare, never printed) | **red** — no Keychain item is ever created (also unreachable today because metadata is missing first) |
| Synthetic key never appears in extension-owned metadata, logs, session output, server facts, or sampled child argv; only `auth.json` may hold it | **red** — key is stored plaintext in the extension's own config file |
| Env-only credential stays unmanaged (no metadata, or valid zero-account metadata) and still works | **red** — env key is imported into the extension's plaintext config; the request itself still succeeds |

## Observed failures (run on this machine, full `npm test`)

```
AssertionError [ERR_ASSERTION]: managed metadata missing at
pi-slice1-<tmp>/agent-persistent/opencode-rotation/accounts.json
AssertionError [ERR_ASSERTION]: env-only credential leaked into managed files:
opencode-keys.json
```

Both reds are the intended missing secure behaviors: adoption as `default`
with Keychain-backed storage does not exist, and the env-only credential is
imported instead of left unmanaged. The persistent branch fails at the
metadata assertion before the Keychain read-back can run; once adoption
lands, the in-place Keychain verification and the metadata-driven cleanup
become the active checks. No harness/setup assertion failed; all 49
pre-existing tests still pass (52 total, 3 failing acceptance entries).

## Notes

- The env-only branch is covered here, not deferred.
- Teardown deletes only the managed Keychain pairs recorded in this test's
  metadata, under the exact service `pi-opencode-go-rotation`, in `finally`
  blocks, and deletes the temporary agent directory, even on failure. Today
  the journeys create no Keychain items (legacy plaintext behavior), so
  cleanup is a no-op that becomes active once the secure backend lands.
- Evidence contains no raw logs, no home paths, and no key material.
