// Extension hook behavior on the secure pool architecture.
//
// Adapted from the pre-slice hook suite: the plaintext config and index-keyed
// health maps are gone (invalidated by the security model), but the behavioral
// coverage survives in the single-account secure model: awaited runtime
// application, provider scoping, watchdog abort semantics, quota blocking with
// authoritative resets, stale/late decision protection, no-secret status and
// usage output, cross-session isolation, and the refused plaintext `add`.
// Multi-account rotation orchestration moves to Slice 4's coordinator tests.

import assert from "node:assert/strict";
import test from "node:test";
import { statSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { FetchApi, OpenCodeGoUsageWindow } from "../src/index.ts";
import { parseOpenCodeGoUsage } from "../src/index.ts";
import { newAccountId, type AccountId, type AccountMeta, type PoolMetadata } from "../src/contracts.ts";
import { createEmptyMetadata } from "../src/storage/metadata.ts";
import { FakeSecretBackend } from "./support/fake-secret-backend.ts";
import { createSecureHarness, type SecureHarness } from "./support/extension-harness.ts";

function poolAccount(id: AccountId, name = "default", createdAt = 1_724_800_000_000): AccountMeta {
	return { id, name, createdAt, origin: "auth-json", secretState: "present" };
}

function poolWithOneAccount(id: AccountId, name = "default"): PoolMetadata {
	const metadata = createEmptyMetadata();
	metadata.accounts.push(poolAccount(id, name));
	metadata.activeAccountId = id;
	return metadata;
}

function syntheticKey(purpose: string): string {
	return `sk-hook-${purpose}-${Math.random().toString(36).slice(2)}`;
}

// --- Upstream pure helpers (unaltered behavior) -----------------------------

test("usage helpers parse the upstream response shape", () => {
	const rollingWindow = {
		name: "rolling",
		status: "active",
		usagePercent: 12,
		resetAt: "2026-08-13T00:00:00Z",
	} satisfies OpenCodeGoUsageWindow;
	assert.deepEqual(parseOpenCodeGoUsage({
		usage: {
			rolling: { status: "ok", percent: 12, resetsAt: "2026-08-13T00:00:00Z" },
			weekly: { status: "rate-limited", percent: 100, resetsAt: "2026-08-19T00:00:00Z" },
		},
	}), {
		windows: [
			rollingWindow,
			{ name: "weekly", status: "rate-limited", usagePercent: 100, resetAt: "2026-08-19T00:00:00Z" },
		],
	});
	assert.deepEqual(parseOpenCodeGoUsage({
		plan: "lite",
		useBalance: true,
		windows: [{ name: "5-hour", status: "ok", usagePercent: 70, resetInSec: 8_100, used: 8.4, limit: 12 }],
	}), {
		windows: [{ name: "5-hour", status: "active", usagePercent: 70, resetInSec: 8_100, used: 8.4, limit: 12 }],
	});
	assert.deepEqual(parseOpenCodeGoUsage({ windows: [{ name: "5-hour", status: "bad" }] }), { windows: [{ name: "5-hour", status: "unknown" }] });
});

// --- Secure adoption and application ----------------------------------------

test("session start adopts the persistent auth.json key as managed `default` and applies it once", async () => {
	const key = syntheticKey("persist");
	const harness = createSecureHarness({ authJsonKey: key });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);

		const pool = harness.readPool();
		assert.equal(pool.schemaVersion, 2);
		assert.equal(pool.accounts.length, 1);
		const account = pool.accounts[0];
		assert.equal(account.name, "default");
		assert.equal(account.origin, "auth-json");
		assert.equal(account.secretState, "present");
		assert.equal(pool.activeAccountId, account.id);

		assert.deepEqual(harness.recorder.providersApplied(), ["opencode-go"], "apply is scoped and awaited");
		assert.equal(harness.backend.writes, 1);
		assert.equal(harness.backend.secrets().get(account.id), key, "the fake backend holds the adopted secret");

		// A subsequent request reuses the applied credential without re-reading.
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.setCount, 1);
		assert.equal(harness.recorder.removeCount, 0);

		// Metadata (and its directory) is private on disk.
		const metadataPath = harness.metadataPath;
		assert.equal(statSync(metadataPath).mode & 0o777, 0o600);
		assert.equal(statSync(join(harness.agentDir, "opencode-rotation")).mode & 0o777, 0o700);
		assert.equal(readFileSync(metadataPath, "utf-8").includes(key), false, "metadata must never hold the key");
	} finally {
		harness.cleanup();
	}
});

test("an empty pool with no auth.json never creates metadata, applies nothing, and never clears", async () => {
	const harness = createSecureHarness({});
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);

		assert.equal(existsSync(harness.metadataPath), false, "do-no-harm: no metadata file for an empty pool");
		assert.equal(harness.recorder.setCount, 0);
		assert.equal(harness.recorder.removeCount, 0, "Pi's own env credential chain is never cleared");
		assert.equal(harness.backend.writes, 0);
		assert.equal(harness.state.notifications.some((n) => /imported/i.test(n)), false);
	} finally {
		harness.cleanup();
	}
});

// --- Stale runtime override across an externally emptied pool -----------------
//
// Do-no-harm is bound to proof: applyManagedCredential clears the runtime
// override only when the in-memory WeakMap proves this extension previously
// applied one to that exact registry. A genuinely unmanaged empty pool never
// calls clear. The regression tests below model another process emptying the
// shared metadata store (writePool overwrites the on-disk document exactly as
// a second process's session would).

test("a stale override is cleared exactly once after another process empties the pool, across session reload", async () => {
	const id = newAccountId();
	const harness = createSecureHarness({ initialPool: poolWithOneAccount(id), secrets: [[id, syntheticKey("stale1")]] });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		assert.equal(harness.recorder.setCount, 1, "the extension applied a managed override");

		// Knowledge must survive session_start/reload (the WeakMap entry is not
		// wiped on session start), so the override is still recognized later.
		await harness.pi.emit("session_start", { reason: "reload" }, harness.ctx);

		// Another process empties the shared metadata pool.
		harness.writePool(createEmptyMetadata());

		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.removeCount, 1, "the stale override is cleared exactly once");
		assert.equal(harness.recorder.setCount, 1, "no new key is applied for the empty pool");
		assert.equal(harness.state.notifications.some((n) => /could not be cleared/.test(n)), false, "no spurious clear-failure report");

		// A successful clear deletes the dedup state, so later requests never
		// touch the runtime again.
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.removeCount, 1, "clear happened exactly once in total");
	} finally {
		harness.cleanup();
	}
});

test("an always-empty unmanaged pool never calls clear, across session start and reload", async () => {
	const harness = createSecureHarness({});
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.removeCount, 0, "a genuinely unmanaged empty pool must never clear");
		assert.equal(harness.recorder.setCount, 0);

		await harness.pi.emit("session_start", { reason: "reload" }, harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.removeCount, 0, "still never clears after a reload");
		assert.equal(harness.recorder.setCount, 0);
	} finally {
		harness.cleanup();
	}
});

test("a failed runtime clear after external emptying is reported safely and retried", async () => {
	const id = newAccountId();
	const harness = createSecureHarness({ initialPool: poolWithOneAccount(id), secrets: [[id, syntheticKey("stale2")]] });
	harness.recorder.throwRemove = "remove exploded";
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		assert.equal(harness.recorder.setCount, 1);
		harness.writePool(createEmptyMetadata());

		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.removeAttempts, 1, "the clear was attempted");
		assert.equal(harness.recorder.removeCount, 0, "the failed attempt records no success");
		const notes = harness.state.notifications.join("\n");
		assert.match(notes, /could not be cleared/, "clear failure is reported safely");
		assert.doesNotMatch(notes, /sk-hook-stale2/, "no secret material in the report");

		// Dedup state is retained on failure: the next request retries the clear.
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.removeAttempts, 2, "the clear is retried on a later request");
		assert.equal(harness.recorder.removeCount, 0, "still no recorded success");
	} finally {
		harness.cleanup();
	}
});

test("an unsupported runtime clear after external emptying is reported safely, never clears Pi's auth", async () => {
	const id = newAccountId();
	const harness = createSecureHarness({ initialPool: poolWithOneAccount(id), secrets: [[id, syntheticKey("stale3")]] });
	const store = harness.recorder.store as unknown as Record<string, unknown>;
	delete store.removeRuntimeApiKey; // Pi version with apply but no clear
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		assert.equal(harness.recorder.setCount, 1);
		harness.writePool(createEmptyMetadata());

		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.removeCount, 0, "clear is unsupported, so the store is never called");
		assert.match(harness.state.notifications.join("\n"), /could not be cleared/);

		// Dedup retained: a later request re-evaluates (still unsupported, still safe).
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.removeCount, 0);
	} finally {
		harness.cleanup();
	}
});

test("provider scoping: non-opencode-go requests never touch the runtime credential", async () => {
	const harness = createSecureHarness({ authJsonKey: syntheticKey("scope") });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		assert.equal(harness.recorder.setCount, 1);

		Object.assign(harness.ctx, { model: { provider: "anthropic", baseUrl: "https://api.anthropic.com" } });
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.setCount, 1, "anthropic request must not re-apply the managed key");
		assert.equal(harness.recorder.removeCount, 0, "anthropic request must not clear the managed key");

		Object.assign(harness.ctx, { model: { provider: "opencode-go", baseUrl: "https://example.test/opencode" } });
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.setCount, 1, "unchanged selection deduplicates");
	} finally {
		harness.cleanup();
	}
});

test("a metadata revision change invalidates the applied-credential dedup", async () => {
	const harness = createSecureHarness({ authJsonKey: syntheticKey("deduprev") });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		assert.equal(harness.recorder.setCount, 1);

		// Any metadata transaction (here: a watchdog config change) bumps the
		// revision. The dedup is keyed on (account, revision), so the next
		// request must re-read the secret from the backend and re-apply it: a
		// secret replaced by another process cannot be masked by a stale
		// applied-key entry.
		const readsBefore = harness.backend.reads;
		await harness.pi.runCommand("opencode", "watchdog 60", harness.ctx);
		assert.ok(harness.readPool().revision >= 2, "the config change bumped the metadata revision");

		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.setCount, 2, "a new revision must re-apply the credential");
		assert.equal(harness.backend.reads, readsBefore + 1, "the secret is re-read after a revision change");

		// With no further metadata change, requests dedup again.
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.setCount, 2, "same (account, revision) deduplicates");
	} finally {
		harness.cleanup();
	}
});

test("a runtime credential failure is reported and the request path survives", async () => {
	const harness = createSecureHarness({ authJsonKey: syntheticKey("applyfail") });
	harness.recorder.throwSet = "storage exploded";
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);

		assert.equal(harness.recorder.setCount, 0);
		const notes = harness.state.notifications.join("\n");
		assert.match(notes, /failed to apply the managed credential/);
		assert.doesNotMatch(notes, /sk-hook-applyfail/);
		// The managed account exists and the secret is stored; only application failed.
		assert.equal(harness.readPool().accounts.length, 1);
	} finally {
		harness.cleanup();
	}
});

test("an unavailable runtime API fails safely: no apply, Pi's normal chain untouched", async () => {
	const harness = createSecureHarness({
		authJsonKey: syntheticKey("unsupported"),
		registryShape: "authStorage",
	});
	// Remove the detectable store entirely: the applier must return unsupported.
	const registry = harness.ctx.modelRegistry as unknown as Record<string, unknown>;
	delete registry.runtime;
	delete registry.authStorage;
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		assert.equal(harness.recorder.setCount, 0);
		assert.match(harness.state.notifications.join("\n"), /runtime credential API/);
	} finally {
		harness.cleanup();
	}
});

test("a missing managed secret skips application and never falls back to a placeholder", async () => {
	const id = newAccountId();
	const harness = createSecureHarness({
		initialPool: poolWithOneAccount(id),
		// No seeded secret: the backend reports missing.
	});
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		assert.equal(harness.recorder.setCount, 0, "no secret, no apply, no fallback placeholder");
	} finally {
		harness.cleanup();
	}
});

test("an unreadable managed secret skips application with a sanitized warning", async () => {
	const id = newAccountId();
	const secret = syntheticKey("unreadable");
	const harness = createSecureHarness({
		initialPool: poolWithOneAccount(id),
		secrets: [[id, secret]],
	});
	harness.backend.behavior.unreadable = { [id]: { code: "locked", message: "Keychain access is not allowed for this process" } };
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		assert.equal(harness.recorder.setCount, 0);
		const notes = harness.state.notifications.join("\n");
		assert.match(notes, /secret is unavailable/);
		assert.doesNotMatch(notes, /sk-hook-unreadable/);
	} finally {
		harness.cleanup();
	}
});

// --- Watchdog behavior (preserved on the single-account pool) ---------------

test("the watchdog is disabled by default and creates no timers", async () => {
	const harness = createSecureHarness({ authJsonKey: syntheticKey("wd0") });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.timers.size, 0, "no timers while disabled");
		await harness.pi.runCommand("opencode", "watchdog status", harness.ctx);
		assert.match(harness.state.notifications.at(-1) ?? "", /Watchdog: off/);
	} finally {
		harness.cleanup();
	}
});

test("hook replay aborts a no-response hang and reports the only-account situation", async () => {
	const harness = createSecureHarness({ authJsonKey: syntheticKey("wdhang") });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.runCommand("opencode", "watchdog on", harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		const setsBeforeTimeout = harness.recorder.setCount;

		harness.clock.advance(90_000);
		harness.timers.fireAll();
		const results = await harness.pi.emit("message_end", {
			message: { role: "assistant", provider: "opencode-go", stopReason: "abort", errorMessage: "" },
		}, harness.ctx);

		assert.equal(harness.state.aborts, 1);
		assert.match(JSON.stringify(results), /waiting for response stalled/);
		assert.match(JSON.stringify(results), /no other managed account/);
		assert.equal(harness.recorder.setCount, setsBeforeTimeout, "timeout handling must not rotate or re-apply the credential");
	} finally {
		harness.cleanup();
	}
});

test("a late 429 after a watchdog timeout does not double-handle the account", async () => {
	const harness = createSecureHarness({ authJsonKey: syntheticKey("wd429") });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.runCommand("opencode", "watchdog on", harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		const setsBefore429 = harness.recorder.setCount;

		harness.clock.advance(90_000);
		harness.timers.fireAll();

		harness.clock.advance(6_000);
		await harness.pi.emit("after_provider_response", { status: 429 }, harness.ctx);

		const pool = harness.readPool();
		assert.deepEqual(pool.quotaBlockedUntil, {}, "guard: no double handling after the watchdog path");
		assert.equal(harness.recorder.setCount, setsBefore429, "the late 429 must not re-apply the credential");
	} finally {
		harness.cleanup();
	}
});

test("disabling the watchdog clears the stale timeout guard so a later 429 is handled once", async () => {
	const harness = createSecureHarness({ authJsonKey: syntheticKey("wdguard") });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.runCommand("opencode", "watchdog on", harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		harness.clock.advance(90_000);
		harness.timers.fireAll();

		await harness.pi.runCommand("opencode", "watchdog off", harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		harness.clock.advance(6_000);
		await harness.pi.emit("after_provider_response", { status: 429 }, harness.ctx);

		assert.match(harness.state.notifications.join("\n"), /HTTP 429/);
	} finally {
		harness.cleanup();
	}
});

test("hook replay reuses the already-handled 429 selection when the body hangs", async () => {
	const harness = createSecureHarness({ authJsonKey: syntheticKey("wdreuse") });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.runCommand("opencode", "watchdog on", harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		await harness.pi.emit("after_provider_response", { status: 429 }, harness.ctx);
		const setsBeforeTimeout = harness.recorder.setCount;

		harness.clock.advance(90_000);
		harness.timers.fireAll();
		const results = await harness.pi.emit("message_end", {
			message: { role: "assistant", provider: "opencode-go", stopReason: "abort", errorMessage: "" },
		}, harness.ctx);

		assert.equal(harness.state.aborts, 1);
		assert.equal(harness.recorder.setCount, setsBeforeTimeout, "replay of an already-handled 429 must not re-apply");
		assert.match(JSON.stringify(results), /last HTTP 429/);
		assert.match(JSON.stringify(results), /retrying/);
	} finally {
		harness.cleanup();
	}
});

test("watchdog events are recorded and listed without secret material", async () => {
	const harness = createSecureHarness({ authJsonKey: syntheticKey("wdevents") });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.runCommand("opencode", "watchdog 60", harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		harness.clock.advance(60_000);
		harness.timers.fireAll();

		await harness.pi.runCommand("opencode", "events", harness.ctx);
		const notes = harness.state.notifications.join("\n");
		assert.match(notes, /waiting for response/);
		assert.doesNotMatch(notes, /sk-hook-wdevents/);
	} finally {
		harness.cleanup();
	}
});

// --- Quota blocking and stale decisions -------------------------------------

async function inviteQuotaBlock(harness: SecureHarness, id: AccountId, errorMessage: string): Promise<PoolMetadata> {
	await harness.pi.emit("message_end", {
		message: { role: "assistant", provider: "opencode-go", stopReason: "error", errorMessage },
	}, harness.ctx);
	return harness.readPool();
}

test("fixed-window quota errors block the account with the authoritative reset", async () => {
	const id = newAccountId();
	const harness = createSecureHarness({ initialPool: poolWithOneAccount(id), secrets: [[id, syntheticKey("quota")]] });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		const reset = Date.parse("2026-08-01T12:00:00Z");
		const pool = await inviteQuotaBlock(harness, id, "You have exceeded the 5-hour usage quota. It will reset at 2026-08-01T12:00:00Z");
		assert.equal(pool.quotaBlockedUntil[id], reset);
		// The blocked account is not re-applied for the next request (no runtime touch).
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.setCount, 1);
	} finally {
		harness.cleanup();
	}
});

test("fixed-window quota errors fall back to the default block when no reset is parseable", async () => {
	const id = newAccountId();
	const harness = createSecureHarness({ initialPool: poolWithOneAccount(id), secrets: [[id, syntheticKey("quota2")]] });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		const pool = await inviteQuotaBlock(harness, id, "You have exceeded the 5-hour usage quota.");
		assert.equal(pool.quotaBlockedUntil[id], 3_600_000);
	} finally {
		harness.cleanup();
	}
});

test("response quota handling and message_end cannot block twice", async () => {
	const id = newAccountId();
	const fetch: FetchApi = async () => ({
		ok: true,
		status: 200,
		json: async () => ({ windows: [{ name: "weekly", status: "rate-limited", resetInSec: 3_600 }] }),
	});
	const harness = createSecureHarness({ initialPool: poolWithOneAccount(id), secrets: [[id, syntheticKey("quota3")]], fetch });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		await harness.pi.emit("after_provider_response", { status: 429 }, harness.ctx);
		const reset = Date.parse("2026-08-01T12:00:00Z");
		const pool = await inviteQuotaBlock(harness, id, "You have exceeded the weekly usage quota. It will reset at 2026-08-01T12:00:00Z");
		assert.equal(pool.quotaBlockedUntil[id], reset);
		assert.equal(harness.recorder.setCount, 1, "no double application");
		assert.equal(harness.backend.reads >= 2, true, "usage check read the secret from the backend");
	} finally {
		harness.cleanup();
	}
});

test("an authoritative message reset replaces a longer usage fallback", async () => {
	const id = newAccountId();
	const fetch: FetchApi = async () => ({
		ok: true,
		status: 200,
		json: async () => ({ windows: [{ name: "weekly", status: "rate-limited" }] }),
	});
	const harness = createSecureHarness({ initialPool: poolWithOneAccount(id), secrets: [[id, syntheticKey("quota4")]], fetch });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		await harness.pi.emit("after_provider_response", { status: 429 }, harness.ctx);
		assert.equal(harness.readPool().quotaBlockedUntil[id], 3_600_000, "usage fallback");

		await harness.pi.emit("message_end", {
			message: {
				role: "assistant",
				provider: "opencode-go",
				stopReason: "error",
				errorMessage: "You have exceeded the weekly usage quota. It will reset at 2026-08-01T00:30:00Z",
			},
		}, harness.ctx);
		assert.equal(harness.readPool().quotaBlockedUntil[id], Date.parse("2026-08-01T00:30:00Z"));
	} finally {
		harness.cleanup();
	}
});

test("a fixed-window message upgrades a transient 429 handling without blocking twice", async () => {
	const id = newAccountId();
	const harness = createSecureHarness({
		initialPool: poolWithOneAccount(id),
		secrets: [[id, syntheticKey("quota5")]],
		fetch: async () => ({ ok: false, status: 503, json: async () => ({}) }),
	});
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		await harness.pi.emit("after_provider_response", { status: 429 }, harness.ctx);
		const reset = Date.parse("2026-08-01T12:00:00Z");
		await harness.pi.emit("message_end", {
			message: {
				role: "assistant",
				provider: "opencode-go",
				stopReason: "error",
				errorMessage: "You have exceeded the weekly usage quota. It will reset at 2026-08-01T12:00:00Z",
			},
		}, harness.ctx);

		assert.equal(harness.readPool().quotaBlockedUntil[id], reset);
		assert.equal(harness.recorder.setCount, 1);
	} finally {
		harness.cleanup();
	}
});

test("one transient 429 request cannot double-handle after the dedup window", async () => {
	const id = newAccountId();
	const harness = createSecureHarness({
		initialPool: poolWithOneAccount(id),
		secrets: [[id, syntheticKey("quota6")]],
		fetch: async () => ({ ok: false, status: 503, json: async () => ({}) }),
	});
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		await harness.pi.emit("after_provider_response", { status: 429 }, harness.ctx);
		const before = harness.state.notifications.length;
		await harness.pi.emit("message_end", {
			message: { role: "assistant", provider: "opencode-go", stopReason: "error", errorMessage: "429 rate limit" },
		}, harness.ctx);
		assert.equal(harness.state.notifications.length - before, 0, "message_end must not re-handle a handled 429");
		assert.deepEqual(harness.readPool().quotaBlockedUntil, {});
	} finally {
		harness.cleanup();
	}
});

test("a new request invalidates a late quota result for the same account", async () => {
	const id = newAccountId();
	let resolveUsage: ((response: Awaited<ReturnType<FetchApi>>) => void) | undefined;
	const harness = createSecureHarness({
		initialPool: poolWithOneAccount(id),
		secrets: [[id, syntheticKey("quota7")]],
		fetch: async () => await new Promise((resolve) => { resolveUsage = resolve; }),
	});
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		const responseHook = harness.pi.emit("after_provider_response", { status: 429 }, harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);

		assert.ok(resolveUsage);
		resolveUsage({
			ok: true,
			status: 200,
			json: async () => ({ windows: [{ name: "5-hour", status: "rate-limited", usagePercent: 100 }] }),
		});
		await responseHook;

		const pool = harness.readPool();
		assert.deepEqual(pool.quotaBlockedUntil, {}, "late usage result must not block the new request's account");
		assert.doesNotMatch(harness.state.notifications.join("\n"), /OpenCode usage/);
	} finally {
		harness.cleanup();
	}
});

test("session reload invalidates a pending quota decision", async () => {
	const id = newAccountId();
	let resolveUsage: ((response: Awaited<ReturnType<FetchApi>>) => void) | undefined;
	const harness = createSecureHarness({
		initialPool: poolWithOneAccount(id),
		secrets: [[id, syntheticKey("quota8")]],
		fetch: async () => await new Promise((resolve) => { resolveUsage = resolve; }),
	});
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		const responseHook = harness.pi.emit("after_provider_response", { status: 429 }, harness.ctx);
		await harness.pi.emit("session_start", { reason: "reload" }, harness.ctx);

		assert.ok(resolveUsage);
		resolveUsage({
			ok: true,
			status: 200,
			json: async () => ({ windows: [{ name: "weekly", status: "rate-limited", resetInSec: 3_600 }] }),
		});
		await responseHook;

		assert.deepEqual(harness.readPool().quotaBlockedUntil, {});
	} finally {
		harness.cleanup();
	}
});

test("removing the only managed account invalidates pending decisions and clears the runtime", async () => {
	const id = newAccountId();
	let resolveUsage: ((response: Awaited<ReturnType<FetchApi>>) => void) | undefined;
	const harness = createSecureHarness({
		initialPool: poolWithOneAccount(id),
		secrets: [[id, syntheticKey("quota9")]],
		fetch: async () => await new Promise((resolve) => { resolveUsage = resolve; }),
	});
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		assert.equal(harness.recorder.setCount, 1);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		const responseHook = harness.pi.emit("after_provider_response", { status: 429 }, harness.ctx);
		await harness.pi.runCommand("opencode", "rm 1", harness.ctx);

		assert.ok(resolveUsage);
		resolveUsage({
			ok: true,
			status: 200,
			json: async () => ({ windows: [{ name: "5-hour", status: "rate-limited", usagePercent: 100 }] }),
		});
		await responseHook;

		assert.equal(harness.readPool().accounts.length, 0);
		assert.equal(harness.backend.secrets().size, 0, "secret deleted after metadata removal");
		assert.equal(harness.recorder.removeCount, 1, "empty pool clears the runtime override");
		assert.deepEqual(harness.readPool().quotaBlockedUntil, {}, "no late block after removal");
	} finally {
		harness.cleanup();
	}
});

// --- rm of the only account with a failed/unsupported clear (F1) --------------
//
// Removing the last account must clear the runtime override only when the
// clear actually succeeds. A failed or unsupported clear keeps the in-memory
// WeakMap proof, so the next opencode-go request/reload empty-pool path retries
// the clear (same discipline as an externally-emptied pool). The account is
// gone either way: metadata removal and secret deletion are independent of the
// runtime clear outcome, and the safe warning never carries secret material.

test("rm of the only account with a failed clear still removes it, retries, and stops after success", async () => {
	const id = newAccountId();
	const harness = createSecureHarness({
		initialPool: poolWithOneAccount(id),
		secrets: [[id, syntheticKey("rmfail1")]],
	});
	harness.recorder.throwRemove = "remove exploded";
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		assert.equal(harness.recorder.setCount, 1, "the extension applied a managed override");

		// Even though the runtime clear fails, the account is still removed from
		// metadata and its local secret is still deleted (metadata/secret removal
		// must never be held hostage by a runtime clear failure).
		await harness.pi.runCommand("opencode", "rm 1", harness.ctx);
		assert.equal(harness.readPool().accounts.length, 0, "metadata/account removal still happens on a failed clear");
		assert.equal(harness.backend.secrets().size, 0, "secret deleted after metadata removal on a failed clear");
		assert.equal(harness.recorder.removeAttempts, 1, "the clear was attempted");
		assert.equal(harness.recorder.removeCount, 0, "the failed attempt records no success");
		assert.match(harness.state.notifications.join("\n"), /could not be cleared/, "clear failure is reported safely");
		assert.equal(harness.state.notifications.some((n) => /sk-hook-rmfail1/.test(n)), false, "no secret material in notifications");

		// The WeakMap proof is retained: the next opencode-go request on the now
		// empty pool retries the clear.
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.removeAttempts, 2, "the clear is retried on the next request");
		assert.equal(harness.recorder.removeCount, 0, "still no recorded success");

		// Once a retried clear succeeds the proof is dropped: later requests stop
		// trying, so the runtime is touched exactly once more.
		harness.recorder.throwRemove = undefined;
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.removeCount, 1, "the successful retry records the clear");
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.removeAttempts, 3, "exactly one attempt after the failure, then it stops");
		assert.equal(harness.recorder.removeCount, 1, "no further clears after success");
	} finally {
		harness.cleanup();
	}
});

test("rm of the only account with an unsupported clear still removes it and never touches Pi auth", async () => {
	const id = newAccountId();
	const harness = createSecureHarness({
		initialPool: poolWithOneAccount(id),
		secrets: [[id, syntheticKey("rmunsup1")]],
	});
	const store = harness.recorder.store as unknown as Record<string, unknown>;
	delete store.removeRuntimeApiKey; // Pi version with apply but no clear
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		assert.equal(harness.recorder.setCount, 1, "the extension applied a managed override");

		await harness.pi.runCommand("opencode", "rm 1", harness.ctx);
		assert.equal(harness.readPool().accounts.length, 0, "metadata/account removal still happens on an unsupported clear");
		assert.equal(harness.backend.secrets().size, 0, "secret deleted after metadata removal on an unsupported clear");
		assert.equal(harness.recorder.removeAttempts, 0, "an unsupported clear never calls the runtime store");
		assert.match(harness.state.notifications.join("\n"), /could not be cleared/, "clear failure is reported safely");
		assert.equal(harness.state.notifications.some((n) => /sk-hook-rmunsup1/.test(n)), false, "no secret material in notifications");

		// Proof retained: a later request on the empty pool re-evaluates (still
		// unsupported, still safe, still never touching Pi's own auth).
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.recorder.removeAttempts, 0, "still never calls the runtime store");
		assert.equal(harness.recorder.removeCount, 0);
	} finally {
		harness.cleanup();
	}
});

test("expired quota blocks become eligible again", async () => {
	const id = newAccountId();
	const pool = poolWithOneAccount(id);
	pool.quotaBlockedUntil[id] = 1_000;
	const harness = createSecureHarness({ initialPool: pool, secrets: [[id, syntheticKey("expired")]] });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		assert.equal(harness.recorder.setCount, 0, "still blocked at time 0");

		harness.clock.advance(1_001);
		await harness.pi.emit("session_start", { reason: "reload" }, harness.ctx);
		assert.equal(harness.recorder.setCount, 1, "eligible after the deadline");
	} finally {
		harness.cleanup();
	}
});

// --- Commands ---------------------------------------------------------------

test("plain use refuses a blocked account; use --force overrides and activates", async () => {
	const id = newAccountId();
	const pool = poolWithOneAccount(id);
	pool.quotaBlockedUntil[id] = 9_999_999_999_999;
	const harness = createSecureHarness({ initialPool: pool, secrets: [[id, syntheticKey("use")]] });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.runCommand("opencode", "use 1", harness.ctx);
		assert.match(harness.state.notifications.at(-1) ?? "", /quota-blocked/);
		assert.equal(harness.recorder.setCount, 0, "blocked account must not be activated by plain use");

		await harness.pi.runCommand("opencode", "use 1 --force", harness.ctx);
		assert.equal(harness.readPool().quotaBlockedUntil[id] === undefined, true);
		assert.equal(harness.readPool().activeAccountId, id);
		assert.equal(harness.recorder.setCount, 1);
	} finally {
		harness.cleanup();
	}
});

test("next on a single-account pool reports that there is no next account", async () => {
	const id = newAccountId();
	const harness = createSecureHarness({ initialPool: poolWithOneAccount(id), secrets: [[id, syntheticKey("next")]] });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		await harness.pi.runCommand("opencode", "next", harness.ctx);
		assert.match(harness.state.notifications.at(-1) ?? "", /no next account/);
		assert.equal(harness.readPool().activeAccountId, id);
	} finally {
		harness.cleanup();
	}
});

test("reset clears quota blocks", async () => {
	const id = newAccountId();
	const pool = poolWithOneAccount(id);
	pool.quotaBlockedUntil[id] = 9_999_999_999_999;
	const harness = createSecureHarness({ initialPool: pool, secrets: [[id, syntheticKey("reset")]] });
	try {
		await harness.pi.runCommand("opencode", "reset", harness.ctx);
		assert.deepEqual(harness.readPool().quotaBlockedUntil, {});
	} finally {
		harness.cleanup();
	}
});

test("status shows account names without exposing key material or ids", async () => {
	const id = newAccountId();
	const pool = poolWithOneAccount(id, "work");
	pool.quotaBlockedUntil[id] = 120_000;
	const harness = createSecureHarness({ initialPool: pool, secrets: [[id, syntheticKey("status")]] });
	try {
		await harness.pi.runCommand("opencode", "status", harness.ctx);
		const status = harness.state.notifications.at(-1) ?? "";
		assert.match(status, /work/);
		assert.match(status, /work \[quota-blocked 2m\]/);
		assert.doesNotMatch(status, /sk-hook-status/);
		assert.doesNotMatch(status, /12345678-|^[0-9a-f]{8}-[0-9a-f]{4}/, "labels only, never ids");
	} finally {
		harness.cleanup();
	}
});

test("status on an empty pool never claims a managed credential", async () => {
	const harness = createSecureHarness({});
	try {
		await harness.pi.runCommand("opencode", "status", harness.ctx);
		const status = harness.state.notifications.at(-1) ?? "";
		assert.match(status, /No managed OpenCode Go accounts/);
		assert.doesNotMatch(status, /Using auth\.json key/);
		assert.doesNotMatch(status, /default/);
	} finally {
		harness.cleanup();
	}
});

test("secret-bearing /opencode add is refused and persists nothing", async () => {
	const harness = createSecureHarness({});
	const secret = syntheticKey("add");
	try {
		await harness.pi.runCommand("opencode", `add work ${secret}`, harness.ctx);
		const note = harness.state.notifications.at(-1) ?? "";
		assert.match(note, /Refused/);
		assert.match(note, /masked/);
		assert.doesNotMatch(note, /sk-hook-add/);
		assert.equal(existsSync(harness.metadataPath), false, "no metadata was created");
		assert.equal(harness.backend.writes, 0, "no secret reached the backend");
	} finally {
		harness.cleanup();
	}
});

test("usage fetches the active managed account's usage without exposing key material", async () => {
	const id = newAccountId();
	const calls: Array<{ url: string; authorization?: string }> = [];
	const secret = syntheticKey("usage");
	const harness = createSecureHarness({
		initialPool: poolWithOneAccount(id, "one"),
		secrets: [[id, secret]],
		fetch: async (url, init) => {
			calls.push({ url, authorization: init.headers.Authorization });
			return {
				ok: true,
				status: 200,
				json: async () => ({
					plan: "lite",
					useBalance: false,
					windows: [{ name: "5-hour", status: "active", usagePercent: 70, resetInSec: 8_100, used: 8.4, limit: 12, remaining: 3.6 }],
				}),
			};
		},
	});
	try {
		await harness.pi.runCommand("opencode", "usage", harness.ctx);
		assert.deepEqual(calls, [{ url: "https://opencode.ai/zen/go/v1/usage", authorization: `Bearer ${secret}` }]);
		const notification = harness.state.notifications.at(-1) ?? "";
		assert.match(notification, /OpenCode usage for one/);
		assert.match(notification, /5-hour: active; 70% used; 8\.4\/12 used; 3\.6 remaining; resets in 2h 15m/);
		assert.doesNotMatch(notification, /sk-hook-usage/);
	} finally {
		harness.cleanup();
	}
});

test("usage times out an unresponsive request and aborts the fetch", async () => {
	const harness = createSecureHarness({
		authJsonKey: syntheticKey("usage2"),
		fetch: async (_url, init) => await new Promise((_resolve, reject) => {
			init.signal?.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
		}),
	});
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);
		const command = harness.pi.runCommand("opencode", "usage", harness.ctx);
		// Yield to the microtask queue so the usage request registers its
		// timeout timer, then fire that timer while the fetch is pending.
		await new Promise<void>((resolve) => setTimeout(resolve, 0));
		harness.timers.fireByDelay(10_000);
		await command;
		assert.match(harness.state.notifications.at(-1) ?? "", /timed out after 10s/);
	} finally {
		harness.cleanup();
	}
});

test("unknown command help lists the available command family", async () => {
	const harness = createSecureHarness({});
	try {
		await harness.pi.runCommand("opencode", "unknown", harness.ctx);
		assert.match(harness.state.notifications.at(-1) ?? "", /watchdog|usage/);
	} finally {
		harness.cleanup();
	}
});

// --- Cross-session isolation (shared store) ---------------------------------

test("a stale session shutdown cannot erase pool state added by another session", async () => {
	const agentDir = join(requireTempRoot(), `shared-${Math.random().toString(36).slice(2)}`);
	const shared = new FakeSecretBackend();
	const first = createSecureHarness({ agentDir, authJsonKey: syntheticKey("x1"), backendOverride: shared });
	const second = createSecureHarness({ agentDir, backendOverride: shared });
	try {
		await first.pi.emit("session_start", { reason: "start" }, first.ctx);
		await second.pi.emit("session_start", { reason: "start" }, second.ctx);
		await second.pi.emit("session_shutdown", { reason: "quit" }, second.ctx);

		assert.equal(first.readPool().accounts.length, 1, "shutdown must not remove the account");
	} finally {
		first.cleanup();
		second.cleanup();
	}
});

test("status reloads mutations made by another live session", async () => {
	const agentDir = join(requireTempRoot(), `shared-${Math.random().toString(36).slice(2)}`);
	const shared = new FakeSecretBackend();
	const first = createSecureHarness({ agentDir, authJsonKey: syntheticKey("x2"), backendOverride: shared });
	const second = createSecureHarness({ agentDir, backendOverride: shared });
	try {
		await first.pi.emit("session_start", { reason: "start" }, first.ctx);
		await second.pi.runCommand("opencode", "status", second.ctx);
		assert.match(second.state.notifications.at(-1) ?? "", /default/);
	} finally {
		first.cleanup();
		second.cleanup();
	}
});

function requireTempRoot(): string {
	return tmpdir();
}