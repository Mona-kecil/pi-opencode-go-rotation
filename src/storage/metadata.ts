// Schema-v2 pool metadata: parser, validator, and atomic persistence.
//
// The metadata document is the source of truth for the managed account pool.
// API keys never appear in it: the schema is an explicit allowlist and any
// unknown field -- including a hypothetical `key` -- is rejected. Full-UUID
// account IDs are stable across renames and pool reordering.
//
// Persistence discipline:
//   - atomic: temp file in the same directory, fsync, rename, parent fsync
//     where supported (readers never observe a partial document);
//   - permissions: parent directory 0700 and metadata file 0600 are enforced
//     on every write and repaired when stale; a store that cannot be made
//     private fails the write (fail closed, never best-effort);
//   - complete writes: the whole serialized document is written (short writes
//     are retried, never assumed single-shot);
//   - the cross-process lock path is `accounts.json.lock` in the metadata
//     directory; lock/temp paths never contain an account label or secret.

import { randomUUID } from "node:crypto";
import {
	chmodSync,
	closeSync,
	existsSync,
	fsyncSync,
	mkdirSync,
	openSync,
	readFileSync,
	renameSync,
	rmSync,
	statSync,
	writeSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import {
	isUuidString,
	toAccountId,
	type AccountId,
	type AccountMeta,
	type AccountOrigin,
	type PoolMetadata,
	type WatchdogSettings,
} from "../contracts.ts";

export type { PoolMetadata } from "../contracts.ts";

export const OPENCODE_ROTATION_DIR = "opencode-rotation";
export const ACCOUNTS_FILE = "accounts.json";

export const DEFAULT_WATCHDOG_INITIAL_RESPONSE_MS = 90_000;
export const DEFAULT_WATCHDOG_STREAM_IDLE_MS = 180_000;

const METADATA_FILE_MODE = 0o600;
const STORE_DIR_MODE = 0o700;
const LOCK_TIMEOUT_MS = 10_000;
// Accepted stale-lock tradeoff: a process suspended beyond LOCK_STALE_MS (30s)
// while holding this synchronous lock may have its lock reclaimed by another
// process, which can then write metadata concurrently. This is a deliberate
// liveness-over-perfect-exclusivity tradeoff for a single-machine pool -- the
// synchronous metadata lock is never held across I/O, and no interface change
// is required. A process is normally either inside a short synchronous mutation
// or not holding the lock at all.
const LOCK_STALE_MS = 30_000;
const LOCK_RETRY_MS = 10;

export class MetadataSchemaError extends Error {
	readonly path?: string;

	constructor(message: string, path?: string) {
		super(path === undefined ? message : `${message} at ${path}`);
		this.name = "MetadataSchemaError";
		this.path = path;
	}
}

/** The Pi agent directory: `PI_CODING_AGENT_DIR` or the default `~/.pi/agent`. */
export function getAgentDir(): string {
	return process.env.PI_CODING_AGENT_DIR ?? join(homedir(), ".pi", "agent");
}

export function getMetadataPath(agentDir = getAgentDir()): string {
	return join(agentDir, OPENCODE_ROTATION_DIR, ACCOUNTS_FILE);
}

export function createEmptyMetadata(): PoolMetadata {
	return {
		schemaVersion: 2,
		revision: 0,
		accounts: [],
		backoff: {},
		quotaBlockedUntil: {},
		watchdog: {
			enabled: false,
			initialResponseMs: DEFAULT_WATCHDOG_INITIAL_RESPONSE_MS,
			streamIdleMs: DEFAULT_WATCHDOG_STREAM_IDLE_MS,
		},
	};
}

// --- Validation -------------------------------------------------------------

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

const ALLOWED_TOP_LEVEL_FIELDS = new Set([
	"schemaVersion",
	"revision",
	"accounts",
	"activeAccountId",
	"backoff",
	"quotaBlockedUntil",
	"watchdog",
]);

const ALLOWED_ACCOUNT_FIELDS = new Set(["id", "name", "createdAt", "origin", "secretState"]);

// Nested objects are validated against their own explicit allowlists, so an
// unknown field (including a hypothetical `key`) is rejected at any depth --
// it is never silently dropped from a watchdog or backoff entry.
const ALLOWED_WATCHDOG_FIELDS = new Set(["enabled", "initialResponseMs", "streamIdleMs"]);
const ALLOWED_BACKOFF_ENTRY_FIELDS = new Set(["level", "until"]);

const ACCOUNT_ORIGINS = new Set<AccountOrigin>(["auth-json", "masked-input", "capture", "manifest"]);

function requireOnlyFields(record: Record<string, unknown>, allowed: Set<string>, path: string): void {
	for (const key of Object.keys(record)) {
		if (!allowed.has(key)) {
			throw new MetadataSchemaError(`unknown field "${key}" is not allowed in the metadata schema`, path);
		}
	}
}

function isFiniteNumber(value: unknown): value is number {
	return typeof value === "number" && Number.isFinite(value);
}

function normalizeAccountIdMap(
	value: unknown,
	accountIds: Set<AccountId>,
	path: string,
): Partial<Record<AccountId, number>> {
	if (value === undefined) return {};
	if (!isRecord(value)) throw new MetadataSchemaError("health map must be an object", path);
	const result: Partial<Record<AccountId, number>> = {};
	for (const [key, item] of Object.entries(value)) {
		if (!isUuidString(key)) throw new MetadataSchemaError("health map key must be a full UUID", path);
		const id = toAccountId(key);
		if (!accountIds.has(id)) continue; // stale entry for a removed account: pruned
		if (!isFiniteNumber(item)) throw new MetadataSchemaError("health map value must be a finite number", path);
		result[id] = item as number;
	}
	return result;
}

/**
 * Strictly validate and normalize an untrusted metadata document. Unknown fields
 * are rejected (schema allowlist); health keys that reference removed accounts
 * are pruned. Timestamps are finite Unix epoch milliseconds. Secret material is
 * structurally impossible to represent.
 */
export function parseMetadata(value: unknown, path?: string): PoolMetadata {
	if (!isRecord(value)) throw new MetadataSchemaError("metadata root must be an object", path);
	if (value.schemaVersion !== 2) {
		const seen = String(value.schemaVersion ?? "missing");
		throw new MetadataSchemaError(
			`unsupported metadata schemaVersion ${seen}; secure migration is not performed automatically`,
			path,
		);
	}
	requireOnlyFields(value, ALLOWED_TOP_LEVEL_FIELDS, path ?? "");

	const revision = value.revision ?? 0;
	if (typeof revision !== "number" || !Number.isInteger(revision) || revision < 0) {
		throw new MetadataSchemaError("revision must be a non-negative integer", path);
	}

	if (!Array.isArray(value.accounts)) throw new MetadataSchemaError("accounts must be an array", path);

	const accounts: AccountMeta[] = [];
	const idSet = new Set<AccountId>();
	const nameSet = new Set<string>();

	value.accounts.forEach((entry, index) => {
		if (!isRecord(entry)) throw new MetadataSchemaError(`accounts[${index}] must be an object`, path);
		requireOnlyFields(entry, ALLOWED_ACCOUNT_FIELDS, `${path ?? ""}#accounts[${index}]`);
		if (typeof entry.id !== "string" || !isUuidString(entry.id)) {
			throw new MetadataSchemaError(`accounts[${index}] id must be a full UUID`, path);
		}
		const id = toAccountId(entry.id);
		if (idSet.has(id)) throw new MetadataSchemaError(`accounts[${index}] duplicates account id ${id}`, path);
		if (typeof entry.name !== "string" || entry.name.trim().length === 0) {
			throw new MetadataSchemaError(`accounts[${index}] name must be a non-empty string`, path);
		}
		const nameKey = entry.name.toLocaleLowerCase();
		if (nameSet.has(nameKey)) throw new MetadataSchemaError(`accounts[${index}] name is not unique`, path);
		if (!isFiniteNumber(entry.createdAt)) {
			throw new MetadataSchemaError(`accounts[${index}] createdAt must be a finite number`, path);
		}
		if (typeof entry.origin !== "string" || !ACCOUNT_ORIGINS.has(entry.origin as AccountOrigin)) {
			throw new MetadataSchemaError(`accounts[${index}] origin is invalid`, path);
		}
		if (entry.secretState !== "present" && entry.secretState !== "missing") {
			throw new MetadataSchemaError(`accounts[${index}] secretState is invalid`, path);
		}
		idSet.add(id);
		nameSet.add(nameKey);
		accounts.push({
			id,
			name: entry.name,
			createdAt: entry.createdAt as number,
			origin: entry.origin as AccountOrigin,
			secretState: entry.secretState,
		});
	});

	let activeAccountId: AccountId | undefined;
	if (value.activeAccountId !== undefined) {
		if (typeof value.activeAccountId !== "string" || !isUuidString(value.activeAccountId)) {
			throw new MetadataSchemaError("activeAccountId must be a full UUID", path);
		}
		const candidate = toAccountId(value.activeAccountId);
		if (idSet.has(candidate)) activeAccountId = candidate;
	}
	if (activeAccountId === undefined && accounts.length > 0) activeAccountId = accounts[0].id;

	if (!isRecord(value.watchdog)) throw new MetadataSchemaError("watchdog must be an object", path);
	// Recursive allowlist: any field inside `watchdog` beyond the three known
	// settings (e.g. a stray `key`) is rejected, never silently dropped.
	requireOnlyFields(value.watchdog, ALLOWED_WATCHDOG_FIELDS, `${path ?? ""}#watchdog`);
	const watchdog = value.watchdog;
	if (typeof watchdog.enabled !== "boolean") throw new MetadataSchemaError("watchdog.enabled must be a boolean", path);
	const initialResponseMs = watchdog.initialResponseMs ?? DEFAULT_WATCHDOG_INITIAL_RESPONSE_MS;
	const streamIdleMs = watchdog.streamIdleMs ?? DEFAULT_WATCHDOG_STREAM_IDLE_MS;
	if (!isFiniteNumber(initialResponseMs) || initialResponseMs < 1) {
		throw new MetadataSchemaError("watchdog.initialResponseMs must be a positive number", path);
	}
	if (!isFiniteNumber(streamIdleMs) || streamIdleMs < 1) {
		throw new MetadataSchemaError("watchdog.streamIdleMs must be a positive number", path);
	}
	const watchdogSettings: WatchdogSettings = {
		enabled: watchdog.enabled,
		initialResponseMs,
		streamIdleMs,
	};

	const backoffValue = value.backoff;
	if (backoffValue !== undefined && !isRecord(backoffValue)) {
		throw new MetadataSchemaError("backoff must be an object", path);
	}
	const backoff: PoolMetadata["backoff"] = {};
	if (isRecord(backoffValue)) {
		for (const [key, item] of Object.entries(backoffValue)) {
			if (!isUuidString(key)) throw new MetadataSchemaError("backoff key must be a full UUID", path);
			const id = toAccountId(key);
			if (!idSet.has(id)) continue;
			if (!isRecord(item)) {
				throw new MetadataSchemaError("backoff entry must be an object with a level (1-3) and finite until", path);
			}
			// Recursive allowlist: an unknown field inside a backoff entry (e.g.
			// a hypothetical `key`) is rejected, never silently dropped.
			requireOnlyFields(item, ALLOWED_BACKOFF_ENTRY_FIELDS, `${path ?? ""}#backoff[${key}]`);
			if (!isFiniteNumber(item.until) || ![1, 2, 3].includes(Number(item.level))) {
				throw new MetadataSchemaError("backoff entry must have a level (1-3) and finite until", path);
			}
			backoff[id] = { level: Number(item.level) as 1 | 2 | 3, until: item.until as number };
		}
	}

	const quotaBlockedUntil = normalizeAccountIdMap(value.quotaBlockedUntil, idSet, path ?? "");

	return {
		schemaVersion: 2,
		revision,
		accounts,
		...(activeAccountId === undefined ? {} : { activeAccountId }),
		backoff,
		quotaBlockedUntil,
		watchdog: watchdogSettings,
	};
}

// --- Persistence ------------------------------------------------------------

function sleepSync(milliseconds: number): void {
	const buffer = new Int32Array(new SharedArrayBuffer(4));
	Atomics.wait(buffer, 0, 0, milliseconds);
}

function acquireLock(path: string): string {
	const lockPath = `${path}.lock`;
	const startedAt = Date.now();
	// Create the store directory 0700 from the start; a pre-existing directory
	// with stale permissions is repaired by enforceStorePermissions on write.
	mkdirSync(dirname(path), { recursive: true, mode: STORE_DIR_MODE });

	while (true) {
		try {
			mkdirSync(lockPath, { mode: STORE_DIR_MODE });
			return lockPath;
		} catch (error) {
			if (!(error instanceof Error) || !("code" in error) || error.code !== "EEXIST") throw error;
			try {
				if (Date.now() - statSync(lockPath).mtimeMs > LOCK_STALE_MS) {
					rmSync(lockPath, { recursive: true, force: true });
					continue;
				}
			} catch {
				// released between stat and removal
			}
			if (Date.now() - startedAt >= LOCK_TIMEOUT_MS) {
				throw new Error("Timed out waiting for the OpenCode rotation metadata lock");
			}
			sleepSync(LOCK_RETRY_MS);
		}
	}
}

function withLock<T>(path: string, operation: () => T): T {
	const lockPath = acquireLock(path);
	try {
		return operation();
	} finally {
		rmSync(lockPath, { recursive: true, force: true });
	}
}

function fsyncDirectory(directory: string): void {
	try {
		const descriptor = openSync(directory, "r");
		try {
			fsyncSync(descriptor);
		} finally {
			closeSync(descriptor);
		}
	} catch {
		// Directory fsync is best-effort where unsupported.
	}
}

/**
 * Enforce 0700 on the store directory and 0600 on the metadata file. Failures
 * (directory cannot be created or chmodded, existing metadata cannot be
 * repaired to 0600) throw: a store that cannot be made private must never
 * persist metadata, so writes fail closed instead of continuing insecurely.
 */
export function enforceStorePermissions(path: string): void {
	mkdirSync(dirname(path), { recursive: true });
	chmodSync(dirname(path), STORE_DIR_MODE);
	if (existsSync(path)) chmodSync(path, METADATA_FILE_MODE);
}

/** Write the whole document, retrying short writes; never assume a single shot. */
function writeAllSync(descriptor: number, content: string): void {
	const buffer = Buffer.from(content, "utf-8");
	let offset = 0;
	while (offset < buffer.length) {
		const written = writeSync(descriptor, buffer, offset, buffer.length - offset);
		if (written <= 0) {
			throw new Error("Metadata persistence made no progress; refusing a partial write");
		}
		offset += written;
	}
}

function writeMetadataFileUnlocked(path: string, metadata: PoolMetadata): void {
	const serialized = `${JSON.stringify(metadata, null, 2)}\n`;
	const temporaryPath = `${path}.${process.pid}.${randomUUID()}.tmp`;
	let descriptor: number | undefined;

	enforceStorePermissions(path);
	try {
		descriptor = openSync(temporaryPath, "wx", METADATA_FILE_MODE);
		writeAllSync(descriptor, serialized);
		fsyncSync(descriptor);
		closeSync(descriptor);
		descriptor = undefined;
		chmodSync(temporaryPath, METADATA_FILE_MODE);
		renameSync(temporaryPath, path);
		fsyncDirectory(dirname(path));
	} finally {
		if (descriptor !== undefined) closeSync(descriptor);
		rmSync(temporaryPath, { force: true });
	}
}

function readMetadataFileUnlocked(path: string): PoolMetadata {
	if (!existsSync(path)) return createEmptyMetadata();
	let value: unknown;
	try {
		value = JSON.parse(readFileSync(path, "utf-8"));
	} catch {
		throw new MetadataSchemaError("JSON cannot be read", path);
	}
	return parseMetadata(value, path);
}

function normalizeForWrite(metadata: PoolMetadata): PoolMetadata {
	return parseMetadata(metadata);
}

/** Cross-process metadata transaction. Never holds the lock during I/O. */
export function updateMetadataFile<T>(
	mutator: (draft: PoolMetadata) => T,
	path = getMetadataPath(),
): { metadata: PoolMetadata; result: T } {
	return withLock(path, () => {
		const current = readMetadataFileUnlocked(path);
		const draft: PoolMetadata = JSON.parse(JSON.stringify(normalizeForWrite(current))) as PoolMetadata;
		const result = mutator(draft);
		const next = normalizeForWrite(draft);
		next.revision += 1;
		writeMetadataFileUnlocked(path, next);
		return { metadata: next, result };
	});
}

export function readMetadataFile(path = getMetadataPath()): PoolMetadata {
	return readMetadataFileUnlocked(path);
}
