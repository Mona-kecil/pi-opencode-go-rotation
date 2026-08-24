// Slice 2 acceptance journey: Linux/WSL secure secret-file backend.
//
// User outcome (ROADMAP.md Slice 2): on Linux or WSL a persistent Pi
// `auth.json` opencode-go api_key is adopted through the same secure pool flow
// as macOS. The managed secret is stored beneath the Pi agent directory as one
// opaque full-UUID filename in a mode-0700 directory, as a mode-0600 regular
// file. The real extension/request path reads and applies the stored secret;
// an env-only credential stays unmanaged; native Windows remains unsupported;
// no secret reaches metadata, notifications, or argv.
//
// Runnable on this macOS authoring host without lying about process.platform:
// the real Linux secret-file backend is exercised through the extension's
// injected SecretBackend boundary and the production hook harness
// (`createSecureHarness` → real `createOpencodeGoRotationExtension` from
// `src/index.ts`, fake Pi host with ordered handlers, runtime credential
// recorder). The file backend is rooted at a temporary agent directory, so the
// same POSIX semantics as Linux/WSL are exercised here: mode bits, symlinks,
// non-regular targets, and atomic rename. A full child-process pi journey is
// NOT possible on macOS for this backend (the extension's platform factory
// selects the Keychain on darwin and the wiring is integration-owner work), so
// the harness path is the contract's runnable form — exactly the discipline
// Slice 1's focused tests use.
//
// Module ownership:
//   - Slice 2 owns `src/storage/linux-file.ts` (the frozen parallel-contract
//     module map historically named it `linux-secret-file.ts`; both are
//     accepted so a correct implementation is never rejected for that
//     documented naming drift — `linux-file.ts` wins first per the slice
//     instruction). Each candidate must export:
//
//       createLinuxSecretFileBackend(rootDir: string): SecretBackend
//       linuxSecretsDir(rootDir: string): string   // the 0700 store directory
//
//   - The store directory is resolved under the agent directory (recommended
//     layout `<agentDir>/opencode-rotation/secrets/`). Secret files are named
//     exactly by the full-UUID AccountId — never by an account label. Writes
//     are atomic (temp file + fsync + rename), enforce 0700/0600 on every
//     write, and refuse symlinked store directories or secret paths and
//     non-regular targets.
//   - `src/storage/secret-backend.ts` is integration-owner work. The platform
//     seam below is the acceptance's explicit wiring request:
//     `isManagedSecretBackendSupported("linux")` must become true (Linux and
//     WSL), native `win32` must stay false, and the factory must construct the
//     Linux backend from `getAgentDir()` when selected. Nothing here edits
//     `src/index.ts` or any Slice 1 test.
//
// Red today (intended): the factory predicate is true only for darwin (Linux/
// WSL is not wired yet → the wiring seam below fails), and the Slice 2 module
// `src/storage/linux-file.ts` does not exist, so every journey/security
// sub-test fails on a descriptive assertion — never a module-resolution crash.

import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import {
	chmodSync,
	closeSync,
	existsSync,
	lstatSync,
	mkdirSync,
	mkdtempSync,
	openSync,
	readdirSync,
	readFileSync,
	readSync,
	rmSync,
	statSync,
	symlinkSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import {
	newAccountId,
	type AccountId,
	type PoolMetadata,
	type SecretBackend,
	type SecretReadResult,
} from "../src/contracts.ts";
import { createEmptyMetadata } from "../src/storage/metadata.ts";
import { isManagedSecretBackendSupported } from "../src/storage/secret-backend.ts";
import { createSecureHarness } from "./support/extension-harness.ts";

const TEST_ROOT = dirname(fileURLToPath(import.meta.url));
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MANAGED_METADATA_RELPATH = join("opencode-rotation", "accounts.json");

const UNREADABLE_CODES = ["access-denied", "locked", "invalid-permissions", "io-error"] as const;

// ---------------------------------------------------------------------------
// Slice 2 module seam
// ---------------------------------------------------------------------------

interface LinuxBackendModule {
	createLinuxSecretFileBackend(rootDir: string): SecretBackend;
	linuxSecretsDir(rootDir: string): string;
}

/**
 * The slice owns `src/storage/linux-file.ts`; the frozen contract draft named
 * it `linux-secret-file.ts`. Accept either (file wins) so a correct
 * implementation is never rejected for the documented naming drift. Both are
 * currently absent — the intended red. A missing/not-loadable module resolves
 * to undefined and the sub-tests fail on a descriptive assertion instead of a
 * raw module-resolution crash.
 */
const MODULE_CANDIDATES: string[] = [
	"../src/storage/linux-file.ts",
	"../src/storage/linux-secret-file.ts",
];

const MISSING_MODULE_MSG =
	"Slice 2 Linux file backend module is absent: expected " +
	"src/storage/linux-file.ts (per slice instructions) or the contract-draft " +
	"src/storage/linux-secret-file.ts, exporting createLinuxSecretFileBackend and " +
	"linuxSecretsDir. This is the intended red for the missing backend.";

async function loadLinuxBackendModule(): Promise<LinuxBackendModule | undefined> {
	for (const spec of MODULE_CANDIDATES) {
		try {
			const loaded = (await import(spec)) as Partial<LinuxBackendModule>;
			if (typeof loaded.createLinuxSecretFileBackend === "function"
				&& typeof loaded.linuxSecretsDir === "function") {
				return loaded as LinuxBackendModule;
			}
		} catch {
			// absent or not loadable: try the next candidate
		}
	}
	return undefined;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function syntheticKey(purpose: string): string {
	return `sk-slice2-${purpose}-${randomBytes(8).toString("hex")}`;
}

function makeAgentDir(root: string, name: string): string {
	const agentDir = join(root, name);
	mkdirSync(agentDir, { recursive: true });
	return agentDir;
}

function poolWithOneAccount(id: AccountId, name = "default"): PoolMetadata {
	const metadata = createEmptyMetadata();
	metadata.accounts.push({ id, name, createdAt: 1_724_800_000_000, origin: "auth-json", secretState: "present" });
	metadata.activeAccountId = id;
	return metadata;
}

/** Observe reads/writes across the real file backend without touching its code. */
function instrumentBackend(backend: SecretBackend): SecretBackend & { counts: { reads: number; writes: number } } {
	const counts = { reads: 0, writes: 0 };
	return {
		counts,
		read: async (accountId: AccountId): Promise<SecretReadResult> => {
			counts.reads++;
			return await backend.read(accountId);
		},
		write: async (accountId: AccountId, secret: string): Promise<void> => {
			counts.writes++;
			await backend.write(accountId, secret);
		},
		delete: async (accountId: AccountId): Promise<void> => {
			await backend.delete(accountId);
		},
	};
}

function findFilesContaining(root: string, needle: string, excludedRelativePaths: readonly string[]): string[] {
	const hits: string[] = [];
	const walk = (dir: string) => {
		for (const entry of readdirSync(dir, { withFileTypes: true })) {
			const full = join(dir, entry.name);
			const rel = relative(root, full);
			if (excludedRelativePaths.includes(rel)) continue;
			if (entry.isDirectory()) {
				walk(full);
			} else if (entry.isFile() && !entry.isSymbolicLink()) {
				try {
					if (readFileSync(full, "utf8").includes(needle)) hits.push(rel);
				} catch {
					// unreadable files are skipped; the walk itself stays live
				}
			}
		}
	};
	walk(root);
	return hits;
}

function tryReadManagedMetadata(agentDir: string): { schemaVersion?: unknown; accounts?: unknown } | undefined {
	const path = join(agentDir, MANAGED_METADATA_RELPATH);
	if (!existsSync(path)) return undefined;
	try {
		return JSON.parse(readFileSync(path, "utf8")) as { schemaVersion?: unknown; accounts?: unknown };
	} catch {
		return undefined;
	}
}

/** Assert an async backend call rejects, then checks the safe message contract. */
async function expectRefusal(
	operation: () => Promise<unknown>,
	secret: string,
	agentDir: string,
): Promise<void> {
	await assert.rejects(operation, (error: unknown) => {
		const message = error instanceof Error ? error.message : String(error);
		assert.ok(!message.includes(secret), "refusal message must never include the secret");
		assert.ok(!message.includes(agentDir), "refusal message must never leak the store path");
		assert.ok(message.length < 200, "refusal message stays short");
		return true;
	});
}

// ---------------------------------------------------------------------------
// Acceptance journey
// ---------------------------------------------------------------------------

test("slice 2: linux/wsl secure-file-backed auto-import journey (file backend)", async (t) => {
	const backendModule = await loadLinuxBackendModule();
	const tempRoot = mkdtempSync(join(tmpdir(), "pi-slice2-"));
	try {
		await t.test("platform factory seam: Linux/WSL supported, native Windows unsupported", () => {
			assert.equal(isManagedSecretBackendSupported("darwin"), true, "macOS Keychain remains supported");
			assert.equal(
				isManagedSecretBackendSupported("linux"),
				true,
				"Linux and WSL must be supported by the platform factory (explicit integration wiring request) — intended red today",
			);
			assert.equal(
				isManagedSecretBackendSupported("win32"),
				false,
				"native Windows stays unsupported (no secure backend shipped there)",
			);
		});

		await t.test("persistent auth.json key adopted through the Linux file backend; request path reads and applies it", async () => {
			assert.ok(backendModule !== undefined, MISSING_MODULE_MSG);
			if (!backendModule) return;
			const journeyKey = syntheticKey("persist");
			const agentDir = join(tempRoot, "agent-persistent");
			const backend = instrumentBackend(backendModule.createLinuxSecretFileBackend(agentDir));
			const harness = createSecureHarness({ agentDir, authJsonKey: journeyKey, backendOverride: backend });
			try {
				await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);

				// 1) Adopted through the same secure pool flow: `default`, origin
				//    auth-json, full-UUID id, active cursor.
				const pool = harness.readPool();
				assert.equal(pool.schemaVersion, 2, "schema-v2 metadata");
				assert.equal(pool.accounts.length, 1, "exactly one adopted account");
				const account = pool.accounts[0];
				assert.equal(account.name, "default", "adopted account name");
				assert.equal(account.origin, "auth-json", "adopted from the persistent auth.json");
				assert.equal(account.secretState, "present", "secretState present after adoption");
				assert.equal(pool.activeAccountId, account.id);
				assert.equal(UUID_RE.test(account.id), true, "id is a full UUID");

				// 2) Secret store: under the agent dir, one opaque full-UUID
				//    filename, 0700 directory, 0600 regular file.
				const storeDir = backendModule.linuxSecretsDir(agentDir);
				assert.ok(!isAbsolute(relative(agentDir, storeDir)), "store resolves under the agent dir");
				assert.ok(!relative(agentDir, storeDir).startsWith(".."), "secret store must live under the agent dir");
				assert.equal(statSync(storeDir).mode & 0o777, 0o700, "secret store directory must be 0700");
				const entries = readdirSync(storeDir, { withFileTypes: true });
				assert.deepEqual(entries.filter((entry) => entry.name.endsWith(".tmp")), [], "no temp residue after adoption");
				const secretFiles = entries.filter((entry) => UUID_RE.test(entry.name));
				assert.equal(secretFiles.length, 1, "exactly one opaque full-UUID secret file per account");
				assert.equal(secretFiles[0].name, account.id, "secret filename must be the full opaque UUID");
				assert.equal(secretFiles[0].isFile(), true, "managed secret must be a regular file");
				assert.equal(statSync(join(storeDir, secretFiles[0].name)).mode & 0o777, 0o600, "secret file must be 0600");
				assert.ok(!existsSync(join(storeDir, "default")), "no secret path may be derived from an account label");

				// 3) The stored content is exactly the synthetic key (in-memory
				//    compare; the returned value is never printed or recorded).
				const stored = await backend.read(account.id);
				assert.equal(stored.status, "ok", "managed copy readable from the file");
				if (stored.status !== "ok") throw new Error("unreachable");
				assert.ok(stored.secret === journeyKey, "the stored secret file must hold the adopted key");

				// 4) No secret in metadata, notifications, runtime records, or any
				//    managed file (Pi's own auth.json is the sole permitted holder).
				const leaks = findFilesContaining(agentDir, journeyKey, ["auth.json"]);
				assert.deepEqual(leaks, [], `synthetic key found in managed files: ${leaks.join(", ")}`);
				const firstNotes = harness.state.notifications.join("\n");
				assert.ok(!firstNotes.includes(journeyKey), "adoption notifications must not carry the key");
				assert.ok(!JSON.stringify(harness.recorder.records).includes(journeyKey), "runtime records never hold the secret");

				// 5) The actual extension/request path reads and applies the
				//    stored secret: a fresh extension instance (a second Pi
				//    process) on the same store applies by reading the file.
				const readsBefore = backend.counts.reads;
				const second = createSecureHarness({ agentDir, backendOverride: backend });
				try {
					await second.pi.emit("before_provider_request", {}, second.ctx);
					assert.equal(second.recorder.setCount, 1, "request path must read and apply the managed secret once");
					assert.ok(second.recorder.providersApplied().includes("opencode-go"), "apply is scoped to opencode-go");
					assert.ok(backend.counts.reads > readsBefore, "applying required a read from the file backend");
					assert.ok(!JSON.stringify(second.recorder.records).includes(journeyKey), "second process never records the secret");
				} finally {
					second.cleanup();
				}
				assert.equal(harness.recorder.setCount, 1, "adoption applies the credential exactly once");

				// 6) Production cleanup path: /opencode rm removes metadata and
				//    purges the stored secret file.
				await harness.pi.runCommand("opencode", "rm 1", harness.ctx);
				assert.equal(harness.readPool().accounts.length, 0, "rm removes the managed account");
				const afterRm = await backend.read(account.id);
				assert.equal(afterRm.status, "missing", "rm removes the stored secret file");
				const remaining = readdirSync(storeDir, { withFileTypes: true }).filter((entry) => UUID_RE.test(entry.name));
				assert.equal(remaining.length, 0, "no secret file survives the cleanup");
				assert.ok(!harness.state.notifications.join("\n").includes(journeyKey), "rm notifications must not carry the key");
			} finally {
				harness.cleanup();
			}
		});

		await t.test("env-only credential stays unmanaged and functional", async () => {
			assert.ok(backendModule !== undefined, MISSING_MODULE_MSG);
			if (!backendModule) return;
			const envKey = syntheticKey("env");
			const agentDir = join(tempRoot, "agent-env");
			const backend = instrumentBackend(backendModule.createLinuxSecretFileBackend(agentDir));
			const previous = process.env.OPENCODE_API_KEY;
			process.env.OPENCODE_API_KEY = envKey;
			const harness = createSecureHarness({ agentDir, backendOverride: backend });
			try {
				await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
				await harness.pi.emit("before_provider_request", {}, harness.ctx);

				// Env-only: no managed account is created (no metadata, or a
				// schema-valid zero-account document).
				const meta = tryReadManagedMetadata(agentDir);
				if (meta !== undefined) {
					assert.equal(meta.schemaVersion, 2, "schema-valid metadata");
					assert.ok(
						Array.isArray(meta.accounts) && meta.accounts.length === 0,
						"no managed account may be created from an env-only credential",
					);
				}
				assert.equal(harness.recorder.setCount, 0, "nothing applied for the unmanaged credential");
				assert.equal(harness.recorder.removeCount, 0, "Pi's unmanaged credential chain is never cleared");

				// The file store never receives the env credential.
				assert.equal(backend.counts.writes, 0, "env-only credential must never be written to the file store");
				const storeDir = backendModule.linuxSecretsDir(agentDir);
				if (existsSync(storeDir)) {
					const files = readdirSync(storeDir).filter((name) => UUID_RE.test(name));
					assert.deepEqual(files, [], "no managed secret files from an env-only credential");
				}
				assert.deepEqual(findFilesContaining(agentDir, envKey, []), [], "env-only key must not reach any file");
				assert.ok(!harness.state.notifications.join("\n").includes(envKey), "notifications never carry the env key");
			} finally {
				if (previous === undefined) delete process.env.OPENCODE_API_KEY;
				else process.env.OPENCODE_API_KEY = previous;
				harness.cleanup();
			}
		});

		await t.test("security: exact mode bits, permission repair, and opaque UUID naming", async () => {
			assert.ok(backendModule !== undefined, MISSING_MODULE_MSG);
			if (!backendModule) return;
			const agentDir = makeAgentDir(tempRoot, "sec-mode");
			const backend = backendModule.createLinuxSecretFileBackend(agentDir);
			const storeDir = backendModule.linuxSecretsDir(agentDir);
			try {
				const first = newAccountId();
				const second = newAccountId();
				await backend.write(first, syntheticKey("mode1"));
				assert.equal(statSync(storeDir).mode & 0o777, 0o700, "store dir must be 0700 after create");
				assert.equal(statSync(join(storeDir, first)).mode & 0o777, 0o600, "secret file must be 0600 after create");
				assert.ok(lstatSync(join(storeDir, first)).isFile(), "secret must be a regular file, never a symlink");
				assert.ok(!existsSync(join(storeDir, "default")), "no label-derived filename");
				assert.equal(readdirSync(storeDir).filter((name) => UUID_RE.test(name)).length, 1, "one secret file so far");

				await backend.write(second, syntheticKey("mode2"));
				assert.equal(readdirSync(storeDir).filter((name) => UUID_RE.test(name)).length, 2, "two accounts → two opaque files");

				// Permission repair on every write: stale 0644 file and 0755 dir
				// are restored to 0600/0700 by the next write.
				chmodSync(join(storeDir, first), 0o644);
				chmodSync(storeDir, 0o755);
				await backend.write(first, syntheticKey("mode1b"));
				assert.equal(statSync(join(storeDir, first)).mode & 0o777, 0o600, "permission repair restores 0600");
				assert.equal(statSync(storeDir).mode & 0o777, 0o700, "permission repair restores 0700");
				assert.deepEqual(readdirSync(storeDir).filter((name) => name.endsWith(".tmp")), [], "no temp residue");
			} finally {
				rmSync(agentDir, { recursive: true, force: true });
			}
		});

		await t.test("security: atomic create/replace — readers never observe partial content", async () => {
			assert.ok(backendModule !== undefined, MISSING_MODULE_MSG);
			if (!backendModule) return;
			const agentDir = makeAgentDir(tempRoot, "sec-atomic");
			const backend = backendModule.createLinuxSecretFileBackend(agentDir);
			const storeDir = backendModule.linuxSecretsDir(agentDir);
			const id = newAccountId();
			const file = join(storeDir, id);
			const v1 = syntheticKey("atomic1");
			const v2 = syntheticKey("atomic2");
			let fd = -1;
			try {
				await backend.write(id, v1);
				const before = statSync(file);

				// A reader opens the old file before the replacement and must keep
				// observing the complete old content (atomic replace via rename).
				fd = openSync(file, "r");
				const buf = Buffer.alloc(v1.length);
				readSync(fd, buf, 0, v1.length, 0);
				assert.equal(buf.toString("utf8").slice(0, v1.length), v1, "reader sees v1 before replacement");

				await backend.write(id, v2);
				const after = statSync(file);
				assert.notEqual(after.ino, before.ino, "replace must be atomic via temp+rename (inode changes)");
				const reread = Buffer.alloc(v1.length);
				readSync(fd, reread, 0, v1.length, 0);
				assert.equal(reread.toString("utf8").slice(0, v1.length), v1, "a reader of the old file still observes complete v1 after replace");
				closeSync(fd);
				fd = -1;

				assert.equal(statSync(file).mode & 0o777, 0o600, "replaced file stays 0600");
				assert.equal(statSync(storeDir).mode & 0o777, 0o700, "store dir stays 0700");
				const contents = await backend.read(id);
				assert.equal(contents.status, "ok");
				if (contents.status !== "ok") throw new Error("unreachable");
				assert.ok(contents.secret === v2, "replacement is the new secret");
				assert.equal(readdirSync(storeDir).filter((name) => UUID_RE.test(name)).length, 1, "still exactly one file");
				assert.deepEqual(readdirSync(storeDir).filter((name) => name.endsWith(".tmp")), [], "no temp residue after replace");
			} finally {
				if (fd !== -1) closeSync(fd);
				rmSync(agentDir, { recursive: true, force: true });
			}
		});

		await t.test("security: symlink and non-regular target refusal", async () => {
			assert.ok(backendModule !== undefined, MISSING_MODULE_MSG);
			if (!backendModule) return;

			// 1) Symlinked store directory must be refused; the write never
			//    traverses the link.
			const symStoreAgent = makeAgentDir(tempRoot, "sec-sym-store");
			const symStoreBackend = backendModule.createLinuxSecretFileBackend(symStoreAgent);
			const symStoreDir = backendModule.linuxSecretsDir(symStoreAgent);
			const victimStore = makeAgentDir(tempRoot, "sec-sym-victim");
			mkdirSync(symStoreDir, { recursive: true, mode: 0o700 });
			rmSync(symStoreDir, { recursive: true, force: true });
			symlinkSync(victimStore, symStoreDir, "dir");
			try {
				const s = syntheticKey("symstore");
				await expectRefusal(() => symStoreBackend.write(newAccountId(), s), s, symStoreAgent);
				assert.deepEqual(readdirSync(victimStore), [], "write must never traverse the symlinked store directory");
			} finally {
				rmSync(symStoreAgent, { recursive: true, force: true });
				rmSync(victimStore, { recursive: true, force: true });
			}

			// 2) Symlinked secret file must be refused; the link target is
			//    never created or written through.
			const symFileAgent = makeAgentDir(tempRoot, "sec-sym-file");
			const symFileBackend = backendModule.createLinuxSecretFileBackend(symFileAgent);
			const symFileDir = backendModule.linuxSecretsDir(symFileAgent);
			const victimSecret = join(tempRoot, "sec-sym-file-victim");
			const id = newAccountId();
			try {
				await symFileBackend.write(id, syntheticKey("symfile1"));
				const file = join(symFileDir, id);
				rmSync(file);
				symlinkSync(victimSecret, file);
				const s2 = syntheticKey("symfile2");
				await expectRefusal(() => symFileBackend.write(id, s2), s2, symFileAgent);
				assert.ok(!existsSync(victimSecret), "the symlinked secret target must never be created or written through");
				assert.equal(lstatSync(file).isSymbolicLink(), true, "the offending symlink is left untouched");
				assert.deepEqual(readdirSync(symFileDir).filter((name) => name.endsWith(".tmp")), [], "no temp residue");
			} finally {
				rmSync(symFileAgent, { recursive: true, force: true });
				rmSync(victimSecret, { recursive: true, force: true });
			}

			// 3) Non-regular target (a directory at the secret path) must be
			//    refused rather than silently replaced.
			const nonRegAgent = makeAgentDir(tempRoot, "sec-nonreg");
			const nonRegBackend = backendModule.createLinuxSecretFileBackend(nonRegAgent);
			const nonRegDir = backendModule.linuxSecretsDir(nonRegAgent);
			const id2 = newAccountId();
			try {
				await nonRegBackend.write(id2, syntheticKey("nonreg1"));
				const dirTarget = join(nonRegDir, id2);
				rmSync(dirTarget);
				mkdirSync(dirTarget, { mode: 0o700 });
				const s = syntheticKey("nonreg2");
				await expectRefusal(() => nonRegBackend.write(id2, s), s, nonRegAgent);
				assert.equal(statSync(dirTarget).isDirectory(), true, "the non-regular target is left in place");
				assert.deepEqual(readdirSync(dirTarget), [], "nothing was written inside the non-regular target");
				assert.deepEqual(readdirSync(nonRegDir).filter((name) => name.endsWith(".tmp")), [], "no temp residue");
			} finally {
				rmSync(nonRegAgent, { recursive: true, force: true });
			}
		});

		await t.test("security: missing vs unreadable/invalid-permissions, message hygiene, and extension skip", async () => {
			assert.ok(backendModule !== undefined, MISSING_MODULE_MSG);
			if (!backendModule) return;
			const agentDir = makeAgentDir(tempRoot, "sec-missing");
			const backend = backendModule.createLinuxSecretFileBackend(agentDir);
			const storeDir = backendModule.linuxSecretsDir(agentDir);
			const id = newAccountId();
			const key = syntheticKey("perm");
			try {
				// Missing is distinct from unreadable.
				assert.deepEqual(await backend.read(newAccountId()), { status: "missing" }, "unknown id reads as missing");

				// An unreadable file (owner mode 0000) classifies as
				// invalid-permissions with a sanitized message.
				await backend.write(id, key);
				const file = join(storeDir, id);
				chmodSync(file, 0o000);
				const result = await backend.read(id);
				assert.equal(result.status, "unreadable", "a permission-denied file must read as unreadable");
				if (result.status === "unreadable") {
					assert.ok((UNREADABLE_CODES as readonly string[]).includes(result.code), `safe unreadable code, got ${result.code}`);
					assert.equal(result.code, "invalid-permissions", "unreadable secret file classifies as invalid-permissions");
					assert.ok(!result.message.includes(key), "unreadable message must never include the secret");
					assert.ok(!result.message.includes(agentDir), "unreadable message must never leak the store path");
					assert.ok(result.message.length < 200, "unreadable message stays short");
				}
				chmodSync(file, 0o600);
				const recovered = await backend.read(id);
				assert.equal(recovered.status, "ok", "restoring 0600 makes the secret readable again");
				if (recovered.status === "ok" && recovered.secret !== key) {
					throw new Error("recovered secret mismatch");
				}

				// Extension path: a missing managed secret is skipped (nothing
				// applied, no fallback placeholder).
				const missingAgent = makeAgentDir(tempRoot, "sec-ext-missing");
				const missingBackend = backendModule.createLinuxSecretFileBackend(missingAgent);
				const missingId = newAccountId();
				const missingHarness = createSecureHarness({
					agentDir: missingAgent,
					backendOverride: missingBackend,
					initialPool: poolWithOneAccount(missingId),
				});
				try {
					await missingHarness.pi.emit("before_provider_request", {}, missingHarness.ctx);
					assert.equal(missingHarness.recorder.setCount, 0, "a missing secret must apply nothing");
					assert.equal(missingHarness.recorder.removeCount, 0, "Pi's own chain is untouched");
				} finally {
					missingHarness.cleanup();
				}

				// Extension path: an unreadable managed secret is skipped with a
				// sanitized warning carrying no secret or store path.
				const unreadableAgent = makeAgentDir(tempRoot, "sec-ext-unreadable");
				const unreadableBackend = backendModule.createLinuxSecretFileBackend(unreadableAgent);
				const unreadableId = newAccountId();
				const unreadableKey = syntheticKey("extunread");
				await unreadableBackend.write(unreadableId, unreadableKey);
				chmodSync(join(backendModule.linuxSecretsDir(unreadableAgent), unreadableId), 0o000);
				const unreadableHarness = createSecureHarness({
					agentDir: unreadableAgent,
					backendOverride: unreadableBackend,
					initialPool: poolWithOneAccount(unreadableId),
				});
				try {
					await unreadableHarness.pi.emit("before_provider_request", {}, unreadableHarness.ctx);
					assert.equal(unreadableHarness.recorder.setCount, 0, "an unreadable secret must apply nothing, never a placeholder");
					const notes = unreadableHarness.state.notifications.join("\n");
					assert.match(notes, /secret is unavailable/, "the skip is reported");
					assert.ok(!notes.includes(unreadableKey), "the warning must not carry the secret");
					assert.ok(!notes.includes(unreadableAgent), "the warning must not leak the store path");
				} finally {
					unreadableHarness.cleanup();
				}
			} finally {
				rmSync(agentDir, { recursive: true, force: true });
			}
		});

		await t.test("security: cleanup removes the secret file, is idempotent, and leaves no residue", async () => {
			assert.ok(backendModule !== undefined, MISSING_MODULE_MSG);
			if (!backendModule) return;
			const agentDir = makeAgentDir(tempRoot, "sec-clean");
			const backend = backendModule.createLinuxSecretFileBackend(agentDir);
			const storeDir = backendModule.linuxSecretsDir(agentDir);
			const id = newAccountId();
			try {
				await backend.write(id, syntheticKey("clean1"));
				const file = join(storeDir, id);
				assert.ok(existsSync(file), "secret file exists before delete");

				await backend.delete(id);
				assert.ok(!existsSync(file), "delete removes the secret file");
				assert.deepEqual(await backend.read(id), { status: "missing" }, "read after delete is missing");
				await assert.doesNotReject(() => backend.delete(id), "delete of a missing id is idempotent");
				await assert.doesNotReject(() => backend.delete(newAccountId()), "delete of an unknown id never throws");

				const leftovers = existsSync(storeDir)
					? readdirSync(storeDir).filter((name) => UUID_RE.test(name) || name.endsWith(".tmp"))
					: [];
				assert.deepEqual(leftovers, [], "no secret or temp residue after cleanup");
			} finally {
				rmSync(agentDir, { recursive: true, force: true });
			}
		});
	} finally {
		rmSync(tempRoot, { recursive: true, force: true });
	}
});
