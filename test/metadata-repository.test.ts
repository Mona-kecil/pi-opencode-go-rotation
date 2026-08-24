// Focused tests for stable IDs, schema validation, secret-hostile metadata,
// permissions/atomicity, and cross-process repository behavior.
//
// These cover risks the acceptance journey cannot prove safely: the metadata
// schema must be an explicit allowlist (a hypothetical `key` field is
// rejected), writes are atomic with 0600/0700 permissions, and concurrent
// processes under the file lock never lose mutations.

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import {
	newAccountId,
	toAccountId,
	isUuidString,
	type PoolMetadata,
} from "../src/contracts.ts";
import {
	createEmptyMetadata,
	enforceStorePermissions,
	getMetadataPath,
	MetadataSchemaError,
	parseMetadata,
	readMetadataFile,
	updateMetadataFile,
} from "../src/storage/metadata.ts";
import { FileMetadataRepository } from "../src/storage/repository.ts";
import { detectLegacyPlaintextConfig, resolveLegacyConfigPath } from "../src/storage/legacy-config.ts";

function tempStore(): { directory: string; path: string } {
	const directory = mkdtempSync(join(tmpdir(), "opencode-metadata-test-"));
	mkdirSync(join(directory, "opencode-rotation"), { recursive: true, mode: 0o700 });
	return { directory, path: getMetadataPath(directory) };
}

function accountFixture(overrides: Partial<PoolMetadata["accounts"][number]> = {}) {
	return {
		id: newAccountId(),
		name: "default",
		createdAt: 1_724_800_000_000,
		origin: "auth-json" as const,
		secretState: "present" as const,
		...overrides,
	};
}

test("account ids are full UUIDs and validated end to end", () => {
	const id = newAccountId();
	assert.equal(isUuidString(id), true);
	assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
	assert.equal(toAccountId(id), id);
	assert.throws(() => toAccountId("not-a-uuid"));
	assert.throws(() => toAccountId("12345"));
	assert.equal(isUuidString("4b7c8f2e-5a1d-44c9-b3e0-9c2d1f6a8bcd"), true);
});

test("metadata rejects unknown fields, including any secret-shaped field", () => {
	const id = newAccountId();
	const base = createEmptyMetadata();
	assert.throws(
		() => parseMetadata({ ...base, keys: [{ name: "default", key: "sk-secret" }] }),
		(error) => error instanceof MetadataSchemaError && /unknown field "keys"/.test(error.message),
	);

	// An account entry carrying a key field must be rejected by the allowlist.
	assert.throws(
		() => parseMetadata({
			...base,
			accounts: [{ ...accountFixture({ id }), key: "sk-secret" }],
		}),
		(error) => error instanceof MetadataSchemaError && /unknown field "key"/.test(error.message),
	);
	assert.throws(
		() => parseMetadata({
			...base,
			accounts: [{ ...accountFixture({ id }), apiKey: "sk-secret" }],
		}),
		(error) => error instanceof MetadataSchemaError && /unknown field "apiKey"/.test(error.message),
	);
});

test("metadata recursively rejects unknown fields inside watchdog and backoff entries", () => {
	const base = createEmptyMetadata();

	// `watchdog` is validated against its own explicit allowlist, so a stray
	// `key` inside it is rejected -- never silently dropped.
	assert.throws(
		() => parseMetadata({ ...base, watchdog: { ...base.watchdog, key: "sk-secret" } }),
		(error) => error instanceof MetadataSchemaError
			&& /unknown field "key"/.test(error.message)
			&& /#watchdog/.test(error.message),
		"an unknown field inside watchdog must be rejected at the watchdog path",
	);
	assert.throws(
		() => parseMetadata({ ...base, watchdog: { ...base.watchdog, apiKey: "sk-secret" } }),
		(error) => error instanceof MetadataSchemaError && /unknown field "apiKey"/.test(error.message),
	);

	// An unknown field in a watchdog settings (unknown key name) is also
	// rejected, even though it is not secret-shaped.
	assert.throws(
		() => parseMetadata({ ...base, watchdog: { ...base.watchdog, nonsense: 1 } }),
		(error) => error instanceof MetadataSchemaError && /unknown field "nonsense"/.test(error.message),
	);

	// Each `backoff` entry is validated against its own allowlist (level, until).
	const id = newAccountId();
	const accounts = [accountFixture({ id })];
	assert.throws(
		() => parseMetadata({
			...base,
			accounts,
			backoff: { [id]: { level: 1, until: 1_724_800_300_000, key: "sk-secret" } },
		}),
		(error) => error instanceof MetadataSchemaError
			&& /unknown field "key"/.test(error.message)
			&& /#backoff/.test(error.message),
		"an unknown field inside a backoff entry must be rejected at the backoff path",
	);
	assert.throws(
		() => parseMetadata({
			...base,
			accounts,
			backoff: { [id]: { level: 1, until: 1_724_800_300_000, secret: "sk-secret" } },
		}),
		(error) => error instanceof MetadataSchemaError && /unknown field "secret"/.test(error.message),
	);
	assert.throws(
		() => parseMetadata({
			...base,
			accounts,
			backoff: { [id]: { level: 1, until: 1_724_800_300_000, extra: 42 } },
		}),
		(error) => error instanceof MetadataSchemaError && /unknown field "extra"/.test(error.message),
	);

	// Valid nested documents still parse: the allowlists reject only stray fields.
	const valid = parseMetadata({
		...base,
		accounts,
		backoff: { [id]: { level: 2, until: 1_724_800_300_000 } },
		watchdog: { enabled: true, initialResponseMs: 90_000, streamIdleMs: 180_000 },
	});
	assert.equal(valid.backoff[id]?.level, 2);
	assert.equal(valid.backoff[id]?.until, 1_724_800_300_000);
	assert.equal(valid.watchdog.enabled, true);
});

test("metadata validates ids, names, origins, timestamps, and references", () => {
	const base = createEmptyMetadata();
	const first = accountFixture();

	assert.throws(
		() => parseMetadata({ ...base, accounts: [{ ...accountFixture({ id: "not-a-uuid" as never }) }] }),
		(error) => error instanceof MetadataSchemaError && /id must be a full UUID/.test(error.message),
	);

	assert.throws(
		() => parseMetadata({
			...base,
			accounts: [first, { ...accountFixture(), name: "DEFAULT" }],
		}),
		(error) => error instanceof MetadataSchemaError && /name is not unique/.test(error.message),
	);

	assert.throws(
		() => parseMetadata({
			...base,
			accounts: [{ ...accountFixture({ origin: "env" as never }) }],
		}),
		(error) => error instanceof MetadataSchemaError && /origin is invalid/.test(error.message),
	);

	assert.throws(
		() => parseMetadata({
			...base,
			accounts: [{ ...accountFixture({ createdAt: Number.NaN }) }],
		}),
		MetadataSchemaError,
	);

	assert.throws(
		() => parseMetadata({ ...base, accounts: [first, { ...accountFixture({ id: first.id }) }] }),
		(error) => error instanceof MetadataSchemaError && /duplicates account id/.test(error.message),
	);

	// activeAccountId that does not reference an account is normalized, not kept.
	const parsed = parseMetadata({
		...base,
		activeAccountId: newAccountId(),
		accounts: [first],
	});
	assert.equal(parsed.activeAccountId, first.id);

	// Health keys referencing removed accounts are pruned.
	const stale = parseMetadata({
		...base,
		accounts: [first],
		quotaBlockedUntil: {
			[first.id]: 9_999_999_999_999,
			[newAccountId()]: 9_999_999_999_999,
		},
	});
	assert.deepEqual(Object.keys(stale.quotaBlockedUntil), [first.id]);
});

test("metadata round-trips through read and write", () => {
	const { directory, path } = tempStore();
	try {
		const id = newAccountId();
		updateMetadataFile((draft) => {
			draft.accounts.push({
				id,
				name: "default",
				createdAt: 1_724_800_000_000,
				origin: "auth-json",
				secretState: "present",
			});
			draft.activeAccountId = id;
		}, path);

		const parsed = readMetadataFile(path);
		assert.equal(parsed.schemaVersion, 2);
		assert.equal(parsed.revision, 1);
		assert.equal(parsed.accounts.length, 1);
		assert.equal(parsed.accounts[0].name, "default");
		assert.equal(parsed.accounts[0].origin, "auth-json");
		assert.equal(parsed.activeAccountId, id);
	} finally {
		rmSync(directory, { recursive: true, force: true });
	}
});

test("metadata writes are atomic and enforce store permissions", async () => {
	const { directory, path } = tempStore();
	try {
		const repository = new FileMetadataRepository(path);
		await repository.update((draft) => {
			draft.accounts.push(accountFixture());
		});

		const storeDir = join(directory, "opencode-rotation");
		assert.equal((statSync(storeDir).mode & 0o777), 0o700, "store directory must be 0700");
		assert.equal((statSync(path).mode & 0o777), 0o600, "metadata file must be 0600");
		assert.equal(existsSync(`${path}.lock`), false, "lock must be released");

		// Repair stale permissions on the next write.
		chmodSync(path, 0o644);
		chmodSync(storeDir, 0o755);
		await repository.update((draft) => {
			draft.revision += 10;
		});
		assert.equal((statSync(storeDir).mode & 0o777), 0o700);
		assert.equal((statSync(path).mode & 0o777), 0o600);

		// No stray temp files remain after an atomic write.
		const leftovers = readdirNames(storeDir).filter((name) => name.endsWith(".tmp"));
		assert.deepEqual(leftovers, []);
	} finally {
		rmSync(directory, { recursive: true, force: true });
	}
});

function readdirNames(directory: string): string[] {
	return readdirSync(directory);
}

test("invalid metadata JSON is reported without replacing the file", async () => {
	const { directory, path } = tempStore();
	const invalid = "{ this is not json\n";
	try {
		writeFileSync(path, invalid, { mode: 0o600 });
		assert.throws(() => readMetadataFile(path), MetadataSchemaError);
		assert.equal(readFileSync(path, "utf-8"), invalid, "invalid file must not be clobbered");
		const repository = new FileMetadataRepository(path);
		await assert.rejects(() => repository.update(() => true));
	} finally {
		rmSync(directory, { recursive: true, force: true });
	}
});

test("a legacy schemaVersion is refused with guidance, never auto-migrated", () => {
	const { directory, path } = tempStore();
	try {
		writeFileSync(path, JSON.stringify({ schemaVersion: 1, keys: [{ name: "auth", key: "sk-legacy" }] }), { mode: 0o600 });
		assert.throws(
			() => readMetadataFile(path),
			(error) => error instanceof MetadataSchemaError && /unsupported metadata schemaVersion 1/.test(error.message),
		);
		assert.equal(readFileSync(path, "utf-8").includes("sk-legacy"), true, "legacy file stays untouched");
	} finally {
		rmSync(directory, { recursive: true, force: true });
	}
});

test("concurrent repository updates from separate processes are preserved", async () => {
	const { directory, path } = tempStore();
	try {
		const storeSource = fileURLToPath(new URL("../src/storage/metadata.ts", import.meta.url));
		const runChild = (name: string) => new Promise<void>((resolve, reject) => {
			const child = spawn(process.execPath, [
				"--experimental-strip-types",
				"--input-type=module",
				"-e",
				`import { randomUUID } from "node:crypto";
				 import { updateMetadataFile } from ${JSON.stringify(storeSource)};
				 const id = randomUUID();
				 updateMetadataFile((draft) => {
				   draft.accounts.push({ id, name: ${JSON.stringify(name)}, createdAt: 1, origin: "auth-json", secretState: "present" });
				   const end = Date.now() + 75; while (Date.now() < end) {}
				 }, ${JSON.stringify(path)});`,
			], { stdio: ["ignore", "ignore", "pipe"] });
			let stderr = "";
			child.stderr.on("data", (chunk) => { stderr += String(chunk); });
			child.on("error", reject);
			child.on("close", (code) => {
				if (code === 0) resolve();
				else reject(new Error(`child failed (${code}): ${stderr}`));
			});
		});

		const repository = new FileMetadataRepository(path);
		await repository.update(() => true);
		await Promise.all([runChild("alpha"), runChild("beta")]);

		const finalMeta = await repository.read();
		assert.deepEqual(finalMeta.accounts.map((account) => account.name).sort(), ["alpha", "beta"]);
		assert.equal(finalMeta.revision, 3);
	} finally {
		rmSync(directory, { recursive: true, force: true });
	}
});

test("legacy plaintext config is detected by existence, never read", () => {
	const directory = mkdtempSync(join(tmpdir(), "opencode-legacy-test-"));
	try {
		const legacyPath = join(directory, "opencode-keys.json");
		const previous = process.env.PI_OPENCODE_ROTATION_CONFIG;
		process.env.PI_OPENCODE_ROTATION_CONFIG = legacyPath;
		try {
			assert.equal(detectLegacyPlaintextConfig().detected, false, "absent file not detected");
			writeFileSync(legacyPath, JSON.stringify({ keys: [{ name: "auth", key: "sk-anything" }] }), { mode: 0o600 });
			assert.equal(detectLegacyPlaintextConfig().detected, true, "existing legacy file detected");
			assert.equal(resolveLegacyConfigPath(), legacyPath);
		} finally {
			if (previous === undefined) delete process.env.PI_OPENCODE_ROTATION_CONFIG;
			else process.env.PI_OPENCODE_ROTATION_CONFIG = previous;
		}
	} finally {
		rmSync(directory, { recursive: true, force: true });
	}
});

test("repository.update runs a synchronous mutation and increments the revision", async () => {
	const { directory, path } = tempStore();
	try {
		const repository = new FileMetadataRepository(path);
		const { result, metadata } = await repository.update((draft) => {
			draft.accounts.push(accountFixture());
			return 42;
		});
		assert.equal(result, 42);
		assert.equal(metadata.revision, 1);
		const snapshot = await repository.read();
		assert.equal(snapshot.revision, 1);
		// update must not leave write-side effects for read-only callers
		assert.equal(typeof snapshot.accounts[0].id, "string");
	} finally {
		rmSync(directory, { recursive: true, force: true });
	}
});

// --- Fail-closed permission enforcement --------------------------------------
//
// Writes must fail closed when the store directory cannot be created or
// chmodded to 0700, or when the existing metadata cannot be repaired to 0600:
// a store that cannot be made private must never persist metadata. Directory
// fsync alone remains best-effort.

test("writes fail closed when the store directory cannot be created", async () => {
	const directory = mkdtempSync(join(tmpdir(), "opencode-perm-create-"));
	try {
		// A regular file blocks the store directory path.
		writeFileSync(join(directory, "opencode-rotation"), "blocking file", { mode: 0o600 });
		const path = getMetadataPath(directory);
		const repository = new FileMetadataRepository(path);

		await assert.rejects(() => repository.update(() => true), /ENOTDIR|EEXIST/);
		assert.equal(
			readFileSync(join(directory, "opencode-rotation"), "utf-8"),
			"blocking file",
			"the blocking path must not be clobbered",
		);
		assert.equal(existsSync(`${path}.lock`), false, "no lock residue after a failed write");
		assert.throws(() => enforceStorePermissions(path), /ENOTDIR|EEXIST/, "permission enforcement itself must fail closed");
	} finally {
		rmSync(directory, { recursive: true, force: true });
	}
});

/**
 * macOS-only probe: `chflags uchg` makes a directory immutable, so chmod on it
 * fails even for the owner -- the only portable way to force a chmod failure
 * in a user-level test. Returns false (test skips) on other platforms.
 */
function canMakeImmutable(): boolean {
	if (process.platform !== "darwin") return false;
	const probeDir = mkdtempSync(join(tmpdir(), "opencode-chflags-probe-"));
	const probe = join(probeDir, "probe");
	writeFileSync(probe, "");
	const result = spawnSync("chflags", ["uchg", probe], { encoding: "utf8", timeout: 5_000 });
	spawnSync("chflags", ["nouchg", probe], { encoding: "utf8", timeout: 5_000 });
	rmSync(probeDir, { recursive: true, force: true });
	return result.status === 0;
}

test("writes fail closed when the store directory cannot be chmodded to 0700 (macOS)", async (t) => {
	if (!canMakeImmutable()) {
		t.skip("chflags is unavailable on this platform");
		return;
	}
	const { directory, path } = tempStore();
	const storeDir = join(directory, "opencode-rotation");
	try {
		// Seed one good write so the store exists, then make the directory
		// immutable: chmod to 0700 and the lock mkdir inside it must both fail.
		updateMetadataFile((draft) => { draft.revision += 1; }, path);
		spawnSync("chflags", ["uchg", storeDir], { encoding: "utf8", timeout: 5_000 });
		try {
			assert.throws(
				() => enforceStorePermissions(path),
				/EPERM|Operation not permitted/,
				"a store that cannot be chmodded to 0700 must throw, not continue",
			);
			await assert.rejects(() => new FileMetadataRepository(path).update(() => true), /EPERM/);
		} finally {
			spawnSync("chflags", ["nouchg", storeDir], { encoding: "utf8", timeout: 5_000 });
		}
		assert.equal(statSync(storeDir).mode & 0o777, 0o700, "the store dir returns to 0700 after repair");
	} finally {
		rmSync(directory, { recursive: true, force: true });
	}
});

test("a failed atomic rename fails closed and keeps the previous metadata (macOS)", async (t) => {
	if (!canMakeImmutable()) {
		t.skip("chflags is unavailable on this platform");
		return;
	}
	const { directory, path } = tempStore();
	try {
		updateMetadataFile((draft) => { draft.accounts.push(accountFixture()); }, path);
		const before = readFileSync(path, "utf-8");

		// An immutable target makes the final rename fail (EPERM) even for the
		// owner, exercising the fail-closed path after the temp write.
		spawnSync("chflags", ["uchg", path], { encoding: "utf8", timeout: 5_000 });
		try {
			await assert.rejects(() => new FileMetadataRepository(path).update(() => true), /EPERM/);
		} finally {
			spawnSync("chflags", ["nouchg", path], { encoding: "utf8", timeout: 5_000 });
		}

		assert.equal(readFileSync(path, "utf-8"), before, "the previous metadata must remain intact after a failed write");
		const leftovers = readdirNames(join(directory, "opencode-rotation")).filter((name) => name.endsWith(".tmp"));
		assert.deepEqual(leftovers, [], "temp files are cleaned up after a failed write");
		assert.equal(existsSync(`${path}.lock`), false, "the lock is released after a failed write");
	} finally {
		rmSync(directory, { recursive: true, force: true });
	}
});
