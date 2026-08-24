# Slice 2 acceptance evidence: Linux/WSL secure secret-file backend (red)

Contract commit: `test(slice 2): add failing Linux secure-storage journey`

## Test command

```bash
node --experimental-strip-types --test test/slice-2-linux-secure-storage.test.ts
# full suite: npm test  (114 total = 105 pre-existing green + 9 intended red)
```

## Journey shape

One top-level acceptance with eight sub-tests, runnable on this macOS
authoring host without lying about `process.platform`:

1. **Platform factory seam** (wiring request, no backend module needed):
   `isManagedSecretBackendSupported("linux")` must be true (Linux and WSL);
   `"win32"` must stay false (native Windows unsupported); `"darwin"` stays
   true.
2. **Persistent journey** — a temporary agent dir with a synthetic
   `opencode-go` key in `auth.json`; the real extension (production
   `createSecureHarness` over `src/index.ts`) adopts `default` through the
   same pool flow as macOS, backed by the real Linux secret-file backend
   injected through the extension's existing `SecretBackend` boundary, rooted
   at the temporary agent dir. Asserts: schema-v2 metadata (`default`,
   `auth-json`, full-UUID id), secret stored under the agent dir as one opaque
   full-UUID filename in a 0700 directory as a 0600 regular file, no
   label-derived path, in-memory content compare of the stored secret, no
   secret in metadata/notifications/runtime records/files, a fresh extension
   instance (second Pi process) reading and applying the stored file on the
   request path, and `/opencode rm` purging metadata + the secret file.
3. **Env-only** — `OPENCODE_API_KEY` with no `auth.json`: no managed account,
   nothing applied or cleared, no secret file written, key in no file.
4. **Security cases** (the acceptance proves these safely): exact mode bits
   with permission repair on each write; atomic create/replace (inode change
   + an open reader of the old file never observing partial content);
   symlinked-store-dir / symlinked-secret-file / non-regular-target refusal
   with no traversal and safe messages; missing vs unreadable
   (`invalid-permissions`) classification with sanitized messages and the
   extension skipping missing/unreadable secrets (never a placeholder);
   cleanup that deletes the file, is idempotent, and leaves no residue.

A full child-process pi journey is intentionally not used here: on macOS the
extension's platform factory selects the Keychain, and the Linux factory
wiring is integration-owner work. The contract is therefore proven through the
extension's injected SecretBackend boundary and production hook harness — the
same discipline Slice 1's own focused tests follow.

## Module seam (documented for the executor + integration owner)

- Slice 2 owns `src/storage/linux-file.ts` (the frozen contract draft's module
  map named it `linux-secret-file.ts`; the acceptance accepts either so a
  correct implementation is never rejected for that documented naming drift —
  `linux-file.ts` wins first per the slice instructions). It must export
  `createLinuxSecretFileBackend(rootDir): SecretBackend` and
  `linuxSecretsDir(rootDir): string` (the 0700 store directory).
- `src/storage/secret-backend.ts` is integration-owner work; the acceptance
  defines the wiring request as an assertion, editing no production file and
  no `src/index.ts`.

## Intended red today (run on this machine)

`9` failing acceptance entries, `0` harness/setup crashes; all pre-existing
tests still pass (105).

| Check | Status today |
| --- | --- |
| Platform factory supports Linux/WSL (`isManagedSecretBackendSupported("linux")`), native Windows stays unsupported | **red** — factory is darwin-only; win32 assertion green |
| Journey/security/cleanup sub-tests (adoption, 0700/0600 layout, opaque full-UUID filename, atomic replace, symlink/non-regular refusal, missing vs unreadable, message hygiene, cleanup) | **red** — Slice 2 module absent |

Observed failure reasons (concise; only the two distinct assertion messages):

```
AssertionError: Linux and WSL must be supported by the platform factory
  (explicit integration wiring request) — intended red today
AssertionError: Slice 2 Linux file backend module is absent: expected
  src/storage/linux-file.ts (or the contract-draft linux-secret-file.ts),
  exporting createLinuxSecretFileBackend and linuxSecretsDir.
  This is the intended red for the missing backend.
```

The module-missing failures are clean assertion failures, not
module-resolution crashes: the absent backend is loaded via a guarded dynamic
import, so every required case is reported consistently and no assertion is
hidden.

## Notes

- The factory-seam assertion (`isManagedSecretBackendSupported("linux")`
  true) is the explicit wiring request; it turns green only when the
  integration owner applies the Linux platform selection.
- The journey/security sub-tests depend only on the slice-owned module and
  turn green once `src/storage/linux-file.ts` lands.
- The same test file runs unchanged on a Linux/WSL CI runner (real
  child-process pi journey remains a Slice 8 deliverable).
- Evidence contains no raw logs, no absolute home paths, and no key material.
