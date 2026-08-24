# Slice 1 acceptance evidence: secure persistent-auth auto-import (green)

Contract commit: `test(slice 1): add failing secure auto-import journey` (a9088fa)
Implementation commit: `feat(slice 1): secure existing OpenCode Go credentials`
(implementation commit, this slice — amended in place after the independent QA pass;
the amend SHA is the commit itself, see "QA repairs" below)

## Acceptance journey result

`node --experimental-strip-types --test test/slice-1-secure-auto-import.test.ts` — 3/3 pass on macOS
(exit 0), with every journey's Keychain teardown run to completion:

1. **Persistent credential branch** — a temporary agent dir with a synthetic
   `opencode-go` api_key in `auth.json`: the extension adopted it once as
   managed account `default` (origin `auth-json`, schema-v2 metadata at
   `opencode-rotation/accounts.json`), stored the managed copy in the macOS
   Keychain at exactly `(service=pi-opencode-go-rotation, account=<full-uuid>)`
   (verified in place via `security find-generic-password -w`, compared in
   memory, never printed), completed one real `opencode-go/deepseek-v4-flash`
   request against the scripted local server with the adopted key, and leaked
   the key nowhere: metadata, logs, session output, captured child argv, and
   server facts scans all clean (only Pi's own `auth.json` held it).
2. **Env-only branch** — `OPENCODE_API_KEY` with no `auth.json`: Pi completed
   the request with its unmanaged credential, no managed account was created
   (no metadata file, or a schema-valid metadata file with zero accounts), and
   the key appeared in no file.
3. Keychain teardown deleted only the metadata-recorded `(service, accountId)`
   pairs under the exact extension service.

A separate scoped residue check after all runs (`security dump-keychain` filtered
to the extension service only) found **zero** items under `pi-opencode-go-rotation`.

## Secure architecture delivered (Slice 1 module map)

Per PARALLEL-CONTRACT.md, frozen contracts and Slice 1 implementations:

- `src/contracts.ts` — frozen shared value types and interfaces (branded full-UUID
  `AccountId`, metadata schema, `SecretBackend`, `MetadataRepository`,
  `PersistentCredentialReader`, `CredentialSelection`, `RuntimeCredentialApplier`,
  `FailureObservation`/`RotationDecision`/`RotationCoordinator`, `BackoffPolicy`,
  watchdog contracts, `Clock`/`TimerScheduler`, `SafeReporter`, command boundary,
  `AccountService`, transfer manifest). Interfaces only for Slice 3-7; no placeholder methods.
  Unchanged by the QA repair pass; the `SecretBackend` public interface is untouched.
- `src/storage/metadata.ts` — schema-v2 allowlist parser with **recursive nested
  allowlists**: unknown fields are rejected at the top level, inside each account,
  inside `watchdog`, and inside every `backoff` entry — a hypothetical `key` or any
  unknown field at any depth is rejected, never silently dropped. Full-UUID
  validation, atomic temp-file + fsync + rename + best-effort parent-fsync writes,
  complete writes (short writes retried), and **fail-closed** permission
  enforcement: a store that cannot be created or chmodded to 0700, or existing
  metadata that cannot be repaired to 0600, aborts the write instead of continuing
  insecurely. Cross-process lock; legacy-schema refusal. The accepted stale-lock
  tradeoff is documented next to the lock constants: a process suspended beyond
  30 seconds may have its synchronous lock reclaimed; no interface change.
- `src/storage/repository.ts` — `MetadataRepository` over the file store.
- `src/storage/secret-backend.ts` — backend contract + platform factory (macOS
  Keychain; null elsewhere — Linux/WSL storage is Slice 2) and secret validation
  (rejects empty/multiline/whitespace-bearing secrets).
- `src/storage/macos-keychain.ts` — service exactly `pi-opencode-go-rotation`,
  account = full UUID, writes feed the secret through child stdin to `/usr/bin/security`
  (`-w` final option; argv carries service and account only). The write settlement
  state machine is extracted into `settleKeychainWrite` and pinned by deterministic
  tests: exactly one of {nonzero close, timeout, process error, stdin error} fails
  the write and settles it once; zero close succeeds; later events are no-ops; the
  secret never appears in the settled outcome or in classified failure messages
  (stderr is pattern-matched only, never returned). Read classification
  distinguishes `missing` from `access-denied`/`locked`. Write failures are
  classified purely into fixed safe messages/codes
  (`locked`/`access-denied`/`io-error`/`timeout`); raw child stderr is never returned.
- `src/storage/auth-json.ts` — direct, read-only `auth.json` reader under
  `PI_CODING_AGENT_DIR` (default `~/.pi/agent`); never resolves env/runtime
  credentials and never writes the file.
- `src/storage/legacy-config.ts` — existence-only probe of the old plaintext
  `opencode-keys.json`; when present the extension refuses the managed pool with
  explicit safe guidance (no migration, no rewrite, no delete).
- `src/runtime-applier.ts` — awaited, feature-detected runtime credential
  application for Pi 0.84.2 (`modelRegistry.runtime.setRuntimeApiKey`), sanitized
  failures, and a **runtime provider guard**: a cast or plain-JS caller cannot apply
  or clear any provider other than `opencode-go`; the guard returns a fixed safe
  `unsupported` result without touching the store.
- `src/ui/reporter.ts` — `SafeReporter` contract + label-only pool status.
- `src/accounts/service.ts` — frozen `AccountService` interface (Slice 3 owns the
  implementation).
- `src/index.ts` — integration wiring: one-time `default` auto-import on
  startup/reload of an empty pool, awaited application with an in-memory dedup keyed
  on **(account, metadata revision)** — any metadata/config/import transaction or
  secret replacement bumps the revision, so a stale applied key can never survive a
  newer secret. Do-no-harm: an empty managed pool never clears, strips, or overrides
  Pi auth **unless the in-memory WeakMap proves this extension previously applied an
  override to that exact registry** — after another process empties the pool, that
  stale override is cleared exactly once (awaited), the dedup state is deleted on
  success, and a failed/unsupported clear is reported safely with the dedup state
  kept so the clear is retried on a later request. The WeakMap knowledge survives
  session_start/reload. Adoption rollback deletes the Keychain copy exactly once and
  reports the true rollback outcome; quota-block persistence keyed by stable IDs;
  refused plaintext `add`; legacy plaintext handling retained.

## Pi support range (QA repair)

- All type/dev/peer references replaced: `@mariozechner/pi-coding-agent` is fully
  removed from `package.json` and `package-lock.json` (no remaining package, only
  the unrelated optional `@mariozechner/clipboard*` native deps of pi itself).
- Dev dependency exact `@earendil-works/pi-coding-agent@0.84.2`; peer range
  `>=0.84.2 <0.85.0`. The repo installs, resolves, and typechecks cleanly against
  the 0.84.2 public types (`ExtensionAPI`, `ExtensionContext`, `ModelRegistry`,
  `ModelRuntime.setRuntimeApiKey`/`removeRuntimeApiKey`) with no structural
  weakening of runtime safety; the acceptance journey runs against the real
  `pi 0.84.2` CLI.

## QA repairs (amend of the implementation commit)

The amended commit addresses the independent QA findings without changing the
acceptance test/helper/red evidence and without touching the frozen contract files:

1. `parseMetadata` now rejects unknown fields **recursively**: explicit allowlists
   for `watchdog` and for each `backoff` entry, with focused tests proving a nested
   `key`/unknown field is rejected (never silently dropped) at every depth.
2. Stale runtime override fix: `applyManagedCredential` awaits
   `clearRuntimeCredential` only when the WeakMap proves this extension previously
   applied an override to that exact registry. A genuinely unmanaged empty pool
   never calls clear. Knowledge is preserved across session_start/reload (the
   WeakMap is no longer wiped at session start). On clear success the dedup state
   is deleted; on clear failure/unsupported the state is kept, the condition is
   reported safely, and the clear is retried on a later request. Committed
   cross-session/cross-process-shaped regression tests prove both sides.
3. Permanent auto-import rollback tests: metadata update failure and
   concurrent-adoption-lost each delete the newly written backend item exactly once
   and never report success; a successful adoption never deletes; a failed secret
   write never reaches metadata or deletion.
4. Keychain write settlement plumbing is pinned, not just classification: the
   settlement state machine is extracted for dependency injection and driven by
   deterministic in-memory-child tests (nonzero close, timeout, process error, and
   stdin error each settle once and fail; zero close succeeds; races settle exactly
   once; a synthetic secret never appears in outcomes or classified messages). The
   public `SecretBackend` interface is unchanged.
5. Pi support range narrowed to `@earendil-works/pi-coding-agent` (dev exact
   `0.84.2`, peer `>=0.84.2 <0.85.0`); package-lock updated via `npm install` and
   pruned; install and audit confirmed (0 vulnerabilities after prune).
6. This evidence file reports the current amended wording and only claims proven by
   the runs below.
7. The accepted stale-lock tradeoff is documented in `src/storage/metadata.ts`: a
   process suspended beyond 30 seconds may have its synchronous lock reclaimed; no
   interface change.
8. Last-account removal keeps the same do-no-harm discipline as the empty-pool
   path (F1): `/opencode rm` of the only account clears the runtime override only
   when `clearRuntimeCredential` returns `applied`. A failed or unsupported clear
   retains the WeakMap proof so the next opencode-go request/reload empty-pool path
   retries the clear (exactly like an externally-emptied pool) until it succeeds;
   metadata/account removal and local-secret deletion still happen regardless of
   the clear outcome, the failure is reported safely with the retry note, and no
   secret material ever reaches a notification. Focused regression tests prove the
   failed and unsupported rm-last-account paths, the retained proof + retry, the
   stop-after-success behavior, and that the always-empty unmanaged pool still
   never calls clear.

## Focused checks (lower-level risks the journey cannot prove)

| Check | Where | Status |
| --- | --- | --- |
| Keychain argv/stdin discipline, service/account contract, missing vs denied/locked, sanitized read messages | `test/secret-backend.test.ts` | green |
| Keychain **write** classification: synthetic secret echoed in stderr, home path, nonzero exit, interaction/auth-denial codes, distinct timeout vs spawn-failure codes — all fixed safe messages | `test/secret-backend.test.ts` | green |
| Keychain **write settlement plumbing**: deterministic zero close success; nonzero close, timeout (kills the child), spawn error, stdin error, and synchronous stdin throw each fail and settle exactly once; close/error races settle once; the synthetic secret never appears in outcomes or classified failures; raw stderr is captured for classification only | `test/keychain-write-settlement.test.ts` (8) | green |
| auth.json vs env isolation (read-only, absent/unsupported/unreadable) | `test/auth-json.test.ts` | green |
| Metadata no-secret allowlist **recursively**: unknown fields rejected at top level, in accounts, inside `watchdog`, and inside each `backoff` entry (nested `key` is rejected, never silently dropped); atomicity, 0600/0700 repair, revisions, cross-process concurrency, stable full-UUID IDs, legacy-schema refusal | `test/metadata-repository.test.ts` | green |
| Metadata **fail-closed**: store dir blocked by a file, store dir that cannot be chmodded to 0700, and a failed atomic rename — write rejects, previous metadata intact, temp/lock cleaned up | `test/metadata-repository.test.ts` | green |
| Provider scoping, awaited application, feature detection, sanitized runtime failure | `test/runtime-applier.test.ts` | green |
| Runtime **provider guard**: cast/JS caller cannot apply or clear another provider; store never called | `test/runtime-applier.test.ts` | green |
| **Stale runtime override** (cross-session/cross-process-shaped): a prior managed override is cleared exactly once after another process empties the pool, across session_start/reload; an always-empty unmanaged pool never calls clear; a failed clear is reported safely and retried (dedup retained); an unsupported clear is reported safely and never touches Pi auth | `test/extension-hooks.test.ts` | green |
| **Last-account rm (F1)**: `/opencode rm` of the only account clears the runtime only on `applied`; a failed clear still removes metadata/secret, keeps the WeakMap proof, then the next request retries the clear and stops after success; an unsupported clear still removes the account and never touches Pi auth; no secret material in notifications | `test/extension-hooks.test.ts` | green |
| **Auto-import rollback**: metadata update failure and a lost adoption race each delete the newly written backend item exactly once and never report success; successful adoption never deletes; a failed secret write never reaches metadata or deletion | `test/auto-import-rollback.test.ts` (4) | green |
| Secure-pool hook behavior: adoption, revision-keyed dedup (metadata change re-reads and re-applies the secret; same revision deduplicates), quota blocks with authoritative resets, stale-decision guards, watchdog abort semantics, refused add, cross-session isolation | `test/extension-hooks.test.ts` | green |
| Watchdog pure behavior (unchanged upstream) | `test/watchdog.test.ts` (10) | green |
| Real Keychain write/read/delete round-trip with synthetic data (backend-level smoke: write ok, read-back matched in memory, residue scan clean, secret absent from security output) | smoke run + acceptance | green |

## Verification commands (final run)

- `npm test` — 105/105 pass (102 feature + 3 acceptance entries), 0 skipped.
- focused acceptance `node --experimental-strip-types --test test/slice-1-secure-auto-import.test.ts` — 3/3 pass (exit 0).
- `npm run typecheck` — clean under strict TypeScript against
  `@earendil-works/pi-coding-agent@0.84.2` types.
- `npm run build` — clean (dist regenerated from the amended sources).
- `npm install` + `npm prune` — clean tree (`npm ls` shows only declared packages,
  no extraneous), `npm audit` — 0 vulnerabilities.
- `git diff --check` and `git diff HEAD^ --check` — both clean (EOF/whitespace).
- Keychain residue after all runs — zero items under `pi-opencode-go-rotation`
  (and zero `opencode`-service items at all).
- Immutable files byte-identical: `ROADMAP.md`, `PARALLEL-CONTRACT.md`,
  `test/slice-1-secure-auto-import.test.ts`, `artifacts/slice-1/acceptance-red.md`
  unchanged from a9088fa; `src/contracts.ts` unchanged from the implementation
  commit (it does not exist in a9088fa).

## Security notes

- No production path persists a plaintext key. The old plaintext store is detected
  and refused with guidance, never migrated.
- Keychain secrets travel only through child stdin; argv/metadata/logs/status/
  notifications/session state contain no secret material (verified by the journey's
  file+argv scans and by every focused test's doesNotMatch guards). Write failures
  are classified into fixed safe messages and never return raw stderr.
- Environment-only credentials remain unmanaged; an empty managed pool never clears,
  strips, or overrides Pi auth unless the extension previously applied a managed
  override to that exact registry (WeakMap proof), and a stale override is cleared
  exactly once with honest reporting. Adoption rollback is exact-once and honestly
  reported.
- Evidence contains no raw logs, no home paths, and no key material.