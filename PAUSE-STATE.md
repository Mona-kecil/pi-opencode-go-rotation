# Paused implementation state

Paused at: 2026-08-24T17:44:03Z

## Resume instruction

Read this file, `ROADMAP.md`, and `PARALLEL-CONTRACT.md` before doing any work. Work only in this repository. Do not touch Myspace or `mona-pi-setup`.

Use `opencode-go/deepseek-v4-flash` with `max` reasoning for subagents. Sol requires explicit user approval. Keep separate test-author, executor, and independent-QA roles. Every slice must retain a failing acceptance-contract commit followed by an implementation commit.

No subagents or background commands are running at this pause point.

## Repository state

- Integration branch: `integration/secure-rotation`
- Integration head before this pause-state commit: `50147c1` (`merge: complete secure macOS credential foundation`)
- Slice 1 branch: `slice/1-secure-mac-auto-import`
- Slice 1 implementation: `f84fe8c`
- Slice 2 branch: `slice/2-linux-wsl-storage`
- Slice 2 current head: `1e9c0df`
- Slice 3 branch: `slice/3-masked-account-management`
- Slice 3 current head: `cbde591`
- All three worktrees were clean when paused.
- Use `git worktree list` to rediscover local worktree locations; do not hardcode a user home path.

## Completed foundation: Slice 1

Slice 1 is merged into the integration branch and independently approved.

Delivered:

- Persistent Pi `auth.json` OpenCode Go credential auto-import on macOS only when the managed pool is empty.
- Exact Keychain service `pi-opencode-go-rotation`, account = stable full UUID.
- Environment-only `OPENCODE_API_KEY` remains unmanaged and functional.
- Schema-v2 secret-free metadata, atomic persistence, cross-process lock, `0600` file and `0700` directory.
- Awaited, feature-detected, provider-scoped runtime credential application.
- Safe stale-runtime clearing and retry after cross-process pool removal.
- Plaintext command-argument secret entry refused.
- Frozen shared interfaces in `src/contracts.ts` and ownership rules in `PARALLEL-CONTRACT.md`.
- Direct Pi dependency/type support narrowed to `@earendil-works/pi-coding-agent >=0.84.2 <0.85.0`, tested with 0.84.2.

Final verification at merge: 105/105 tests, strict typecheck, build, zero audit vulnerabilities, real synthetic Keychain journey, zero Keychain residue, independent QA PASS.

Do not amend or rewrite Slice 1 history. Shared contract shapes and integration-owned files remain frozen unless the integration owner explicitly approves a change.

## Slice 2: current contract and required correction

The initial failing contract exists at `1e9c0df`:

- `test/slice-2-linux-secure-storage.test.ts`
- `artifacts/slice-2/acceptance-red.md`

It is intentionally red because Linux factory support and `src/storage/linux-secret-file.ts` do not exist. Existing Slice 1 tests remain green.

Do **not** start the Slice 2 executor yet. First assign a new independent test-contract reviewer and amend `1e9c0df` in place with these corrections:

1. The current file scan incorrectly treats the protected Linux secret file itself as a leak. A correct Linux backend must store the key in exactly one mode-`0600`, UUID-named file. Permit exactly these plaintext holders:
   - Pi's persistent `auth.json`.
   - The exact validated UUID-named secret file under the mode-`0700` secret directory.
   Reject the key in every other file, including metadata, temp files, locks, labels, logs, and artifacts.
2. Use only the canonical frozen module name `src/storage/linux-secret-file.ts`. Remove acceptance of `src/storage/linux-file.ts` and remove claims of naming drift.
3. Correct evidence/comments that claim the managed key appears in no file.
4. Keep `isManagedSecretBackendSupported("linux") === true` as an integration-owner wiring request. Slice 2 owns only `src/storage/linux-secret-file.ts`; `src/storage/secret-backend.ts` remains integration-owner-owned.
5. Ensure wrong permission bits are rejected by explicit mode inspection so the test remains valid under root Linux CI, where mode `0000` may still be readable.

After the contract is corrected, rerun focused/full/typecheck, preserve the intended red, amend the test commit, and push the branch. Then start a Slice 2 executor for the canonical backend module only. The integration owner should add factory wiring as a separate focused integration commit before QA.

## Slice 3: current contract and required correction

The initial failing contract exists at `cbde591`:

- `test/slice-3-masked-account-management.test.ts`
- `test/support/slice3/masked-input-driver.ts`
- `artifacts/slice-3/acceptance-red.md`
- `artifacts/slice-3/red-output.txt`

It is intentionally red because `/opencode add <name>` still refuses instead of opening a masked component. Non-TUI and visible-argument refusal guards are green.

Do **not** start the Slice 3 executor yet. First assign a new independent test-contract reviewer and amend `cbde591` in place:

1. Expand the main production-shaped journey to match `ROADMAP.md`:
   - Begin with `default`.
   - Masked-add `work`.
   - Change the persistent credential reader to a new synthetic key.
   - `/opencode capture backup`.
   - Reject duplicate capture under another label without exposing key material or persisting a fingerprint.
   - Rename while preserving UUID, health state, and backend association.
   - Remove an account and its secret.
   - Create a fresh extension instance over the same metadata/backend and prove labels persist.
2. Keep executor-focused tests for failure injection and edge cases: metadata rollback, backend-delete failure, constant-time duplicate comparison mechanics, replacement yes/no confirmation, and whitespace/multiline validation. Replacement confirmation is mandatory implementation coverage.
3. Strengthen rendering proof:
   - Render errors must fail the test; do not catch them as empty frames.
   - Frames must visibly change as characters are typed.
   - The typed region must contain only mask glyphs/placeholder, never plaintext.
   - The final pre-submit mask must track input length or prove an equivalently strong invariant.
4. Prefer one top-level acceptance journey with subtests.
5. Delete `artifacts/slice-3/red-output.txt`; retain only concise red evidence.
6. Make the test-only persistent credential reader mutable for `capture` while continuing to drive the real registered `/opencode` command.
7. Keep runtime-generated secrets out of assertion messages and evidence. The only secret in command arguments is the deliberate visible-input refusal case.

After correction, rerun focused/full/typecheck, amend the test commit, and push the branch. Then start a Slice 3 executor limited to Slice 3-owned account/input modules. `src/index.ts` remains integration-owner-owned; command wiring should be added by the integration owner as a focused commit before QA.

## Frozen ownership reminders

- Integration owner only: `src/index.ts`, `src/storage/secret-backend.ts`, shared contracts, shared test helpers, reporter wiring.
- Slice 2: `src/storage/linux-secret-file.ts`.
- Slice 3: `src/accounts/service.ts`, `src/accounts/masked-input.ts`, Slice 3-specific tests/support.
- Feature executors may submit wiring requirements but must not edit integration-owned files.
- README and release workflow remain Slice 8 work.

## Security invariants

- Never put a real or synthetic API key in metadata, exports, argv, logs, notifications, status, session state, committed evidence, or assertion output.
- macOS secrets use Keychain.
- Linux/WSL secrets use mode-`0600` UUID-named files under a mode-`0700` directory.
- Native Windows is unsupported.
- Masked input is TUI-only; RPC, JSON, and print modes refuse secret entry.
- Import only persistent `auth.json`; never import `OPENCODE_API_KEY`.
- Do not automatically migrate unknown legacy plaintext files.
- Do not edit Pi retry settings.
- No plaintext or permissive storage fallback.

## Remaining roadmap after Slices 2 and 3

- Slice 4: confirmed-quota rotation and real Pi retry proof.
- Slice 5: ambiguous 429 backoff ladder and clean exhaustion.
- Slice 6: optional two-phase watchdog, disabled by default.
- Slice 7: secret-free metadata transfer.
- Slice 8: packaging, CI matrix, docs, deployment validation, real platform proofs.
- Final self-contained HTML user-flow artifact.
