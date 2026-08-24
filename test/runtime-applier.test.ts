// Focused runtime credential application tests: feature detection, strict
// opencode-go scoping, awaited application, and sanitization on failure.

import assert from "node:assert/strict";
import test from "node:test";
import {
	applyRuntimeCredential,
	clearRuntimeCredential,
	detectRuntimeKeyStore,
	sanitizeRuntimeError,
} from "../src/runtime-applier.ts";

const SECRET = "sk-runtime-secret-value";

function syncStore(): { calls: Array<{ provider: string; secret: unknown }>; store: { setRuntimeApiKey(p: string, s: string): void; removeRuntimeApiKey(p: string): void } } {
	const calls: Array<{ provider: string; secret: unknown }> = [];
	return {
		calls,
		store: {
			setRuntimeApiKey: (provider, secret) => {
				calls.push({ provider, secret });
			},
			removeRuntimeApiKey: (provider) => {
				calls.push({ provider, secret: undefined });
			},
		},
	};
}

test("apply is scoped to opencode-go and passes the secret only to the runtime store", async () => {
	const { calls, store } = syncStore();
	const result = await applyRuntimeCredential({ runtime: store }, "opencode-go", SECRET);
	assert.deepEqual(result, { status: "applied" });
	assert.deepEqual(calls, [{ provider: "opencode-go", secret: SECRET }]);
});

test("application is awaited: a then-able rejection is caught, not unhandled", async () => {
	let settled = false;
	const store = {
		setRuntimeApiKey: async () => {
			await Promise.resolve();
			settled = true;
		},
	};
	const result = await applyRuntimeCredential({ runtime: store }, "opencode-go", SECRET);
	assert.equal(result.status, "applied");
	assert.equal(settled, true, "the promise returned by the store must be awaited");
});

test("async failures are sanitized and never embed the secret", async () => {
	const store = {
		setRuntimeApiKey: async () => {
			throw new Error(`cannot persist key ${SECRET} in /Users/someone/.pi`);
		},
	};
	const result = await applyRuntimeCredential({ runtime: store }, "opencode-go", SECRET);
	assert.equal(result.status, "failed");
	assert.doesNotMatch(result.message, /sk-runtime-secret-value/);
	assert.doesNotMatch(result.message, /\/Users\//);
});

test("sync throw failures are turned into failed results", async () => {
	const store = {
		setRuntimeApiKey: () => {
			throw new Error("storage exploded");
		},
	};
	const result = await applyRuntimeCredential({ runtime: store }, "opencode-go", SECRET);
	assert.equal(result.status, "failed");
	assert.match(result.message, /storage exploded/);
});

test("feature detection: missing or partial runtime APIs are unsupported, never raw-thrown", async () => {
	assert.equal(detectRuntimeKeyStore(undefined), undefined);
	assert.equal(detectRuntimeKeyStore({}), undefined);
	assert.equal(detectRuntimeKeyStore({ runtime: {} }), undefined);
	assert.equal(detectRuntimeKeyStore({ runtime: { setRuntimeApiKey: () => undefined } }) !== undefined, true);

	const unsupported = await applyRuntimeCredential({ runtime: { somethingElse: 1 } }, "opencode-go", SECRET);
	assert.equal(unsupported.status, "unsupported");
	assert.doesNotMatch(unsupported.message, /sk-/);
});

test("legacy authStorage shape is detected alongside the runtime shape", async () => {
	const { calls, store } = syncStore();
	const result = await applyRuntimeCredential({ authStorage: store }, "opencode-go", SECRET);
	assert.equal(result.status, "applied");
	assert.equal(calls[0].provider, "opencode-go");
});

test("clear only when supported; a store without remove is unsupported", async () => {
	const { calls, store } = syncStore();
	const cleared = await clearRuntimeCredential({ runtime: store }, "opencode-go");
	assert.equal(cleared.status, "applied");
	assert.equal(calls[0].provider, "opencode-go");

	const noRemove = await clearRuntimeCredential({ runtime: { setRuntimeApiKey: () => undefined } }, "opencode-go");
	assert.equal(noRemove.status, "unsupported");
});

test("sanitizeRuntimeError redacts the secret even in odd payloads", () => {
	const message = sanitizeRuntimeError(new Error(`boom ${SECRET} tail`), SECRET);
	assert.doesNotMatch(message, /sk-runtime-secret-value/);
	const plain = sanitizeRuntimeError("just a message");
	assert.equal(plain, "just a message");
	const pathless = sanitizeRuntimeError(new Error("failed for /Users/jane/keychain"));
	assert.doesNotMatch(pathless, /\/Users\//);
});

test("a cast or plain-JS caller cannot apply or clear another provider's credential", async () => {
	const { calls, store } = syncStore();

	const applied = await applyRuntimeCredential({ runtime: store }, "anthropic" as never, SECRET);
	assert.equal(applied.status, "unsupported");
	assert.doesNotMatch(applied.message, /sk-runtime-secret-value/, "the fixed message must not embed the secret");
	assert.doesNotMatch(applied.message, /\/Users\//);
	assert.equal(calls.length, 0, "the runtime store must never be called for another provider");

	const cleared = await clearRuntimeCredential({ runtime: store }, "anthropic" as never);
	assert.equal(cleared.status, "unsupported");
	assert.equal(calls.length, 0, "clear must never call the store for another provider");

	// The guarded result is fixed and identical for apply and clear.
	assert.equal(applied.message, cleared.message);
});
