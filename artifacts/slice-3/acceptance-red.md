# Slice 3 — acceptance-red (test-author contract evidence)

Branch: `slice/3-masked-account-management`

## Journey under test

User outcome: on a pool starting with an auto-imported `default`, `/opencode add work`
in the interactive TUI opens a **masked** custom input. Typed secret characters are
never rendered or stored in command text/logs/session output. Confirm writes the
secret through the `SecretBackend`, then metadata under a stable full-UUID id.
Cancel stores nothing. RPC/JSON/print modes refuse secret entry, and visible
trailing secret arguments are refused in every mode.

Covered here (production-shaped, real extension command boundary):

| Step | Status today |
| --- | --- |
| `tui`: `/opencode add work` opens a masked component; submit stores secret + metadata under one stable UUID; frames/logs/status carry no key | **RED (missing masked flow)** |
| `tui`: mask-cancel stores nothing (no backend write, no metadata account) | **RED (missing masked flow)** |
| `rpc`/`json`/`print`: `add` refuses with no masked prompt, no storage, no echo | GREEN (Slice 1 refusal already correct) |
| `tui`: visible trailing secret arg is refused before any prompt | GREEN (Slice 1 refusal already correct) |

This is the intended red: the contract commit fails only because the masked flow
is absent, not on a setup/type error (`tsc --noEmit` and the harness compile clean).

## How the masked UI is modeled

`test/support/slice3/masked-input-driver.ts` models Pi's custom-TUI-component
callback (`ctx.ui.custom()`, pi docs/tui.md) with a deterministic fake renderer
and key stream:

- The extension command handler runs against the real
  `createOpencodeGoRotationExtension`; `/opencode` is the registered command
  boundary under test.
- `ui.custom()` invokes the factory, keeps the component, records every
  `render(80)` frame, and resolves with whatever `done(value)` receives.
- A masked-add is driven as keystrokes (`typeMasked`), then `submitMasked`
  (sends `Key.enter` = `"enter"`) or `cancelMasked` (`Key.escape` = `"escape"`),
  matching the `@earendil-works/pi-tui` key identifiers.
- The plaintext secret exists only in memory: from `done(secret)` to a
  `FakeSecretBackend` write. Failure messages compare secrets with
  `assert.ok(cond, literal)` so no secret value can serialize into output.

## Commands

```sh
npm ci
npm run typecheck            # clean
node --experimental-strip-types --test test/slice-3-masked-account-management.test.ts > artifacts/slice-3/red-output.txt
```

Result (summarized): `pass 2 / fail 2`. The two failures are:

```
masked /opencode add stores the secret with stable ids; frames, logs, status stay clean
  AssertionError: masks: /opencode add work in TUI mode must open a masked input component (it refused/ignored instead)
cancelling the masked /opencode add stores nothing
  AssertionError: masks: /opencode add work cancellation requires the masked input component (it was never opened)
```

## Intended pass contract (executor target)

For `/opencode add <name>` in TUI mode after submit:

- [`ui.customCalls`] ≥ 1 — a masked component was requested via the Pi custom
  component callback.
- [`backend.writes`] exactly 1; backend key = full UUID; stored value equals the
  submitted secret (in-memory compare, never printed).
- Metadata gains the account: same UUID as the backend key, `origin:
  "masked-input"`, `secretState: "present"`, finite `createdAt`; the seeded
  `default` is untouched.
- No rendered frame, notification/status string, or metadata file contains the
  secret. The masked component re-rendered at least once while keys were typed.
- `/opencode status` lists labels only (`default`, `work`) — never the UUID or key.

For cancel: components opened, but no backend write, no metadata change, secret
never rendered/logged.

## Deferred lifecycle assertions (executor-focused tests, documented here)

Kept out of this journey so the red is unambiguously the masked flow. The
executor should assert each in its own focused test:

1. **Rename preserves UUID** — `/opencode rename <old> <new>` changes only
   `name` in metadata; the account `id`, backend secret key, and any
   `quotaBlockedUntil`/`backoff` entries keyed by that id are byte-identical.
2. **Duplicate detection is in-memory only** — seeding the same secret under a
   second name yields a duplicate/refusal, takes no extra backend write, and
   leaves no persisted fingerprint: `opencode-rotation/` gains no file beyond
   `accounts.json` (transient lock/tmp files cleanly removed is acceptable).
3. **Removal deletes the secret without silent metadata corruption** — after
   remove, the metadata entry is gone and the backend no longer holds the
   secret. With a fake backend delete failure the metadata entry is still gone
   and a warning is reported — never a selectable metadata entry carrying
   uncertain secret state.
4. **Replacement requires confirmation** — re-`add` over an existing account or
   secret confirms before overwriting; without confirmation nothing changes
   (no write, no metadata bump).

## Security hygiene

- No synthetic secret is placed in command args except the single deliberate
  visible-input refusal case (`add work <secret>` in TUI, asserting refusal).
- Secret values are generated at test runtime and never written to this repo,
  artifacts, or test output.
- `artifacts/slice-3/red-output.txt` is scanned after capture: zero `sk-`
  markers, and absolute home/temp paths are stripped.
- QA/security re-verification of this contract is independent of the red
  evidence and never depends on executor rationale.
