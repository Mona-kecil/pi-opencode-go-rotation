// Persistent Pi credential reader: reads only the `auth.json` file under the
// agent directory and never resolves environment or runtime credentials. This
// is the isolation boundary that keeps an OPENCODE_API_KEY-only environment
// unmanaged.

import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { FileAuthJsonReader } from "../src/storage/auth-json.ts";

function tempAgentDir(): string {
	const directory = mkdtempSync(join(tmpdir(), "opencode-authjson-test-"));
	mkdirSync(directory, { recursive: true });
	return directory;
}

test("reads the persistent opencode-go api_key entry", async () => {
	const dir = tempAgentDir();
	try {
		writeFileSync(join(dir, "auth.json"), JSON.stringify({
			"opencode-go": { type: "api_key", key: "sk-persistent" },
			"anthropic": { type: "api_key", key: "sk-other-provider" },
		}), { mode: 0o600 });
		const reader = new FileAuthJsonReader(join(dir, "auth.json"));
		const result = await reader.readOpenCodeGo();
		assert.deepEqual(result, { status: "api-key", secret: "sk-persistent" });
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("absent auth.json is absent, and OPENCODE_API_KEY is never consulted", async () => {
	const dir = tempAgentDir();
	try {
		const previous = process.env.OPENCODE_API_KEY;
		process.env.OPENCODE_API_KEY = "sk-env-only";
		try {
			const reader = new FileAuthJsonReader(join(dir, "auth.json"));
			assert.deepEqual(await reader.readOpenCodeGo(), { status: "absent" });
		} finally {
			if (previous === undefined) delete process.env.OPENCODE_API_KEY;
			else process.env.OPENCODE_API_KEY = previous;
		}
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("credential entries of another auth type are unsupported, not imported", async () => {
	const dir = tempAgentDir();
	try {
		writeFileSync(join(dir, "auth.json"), JSON.stringify({
			"opencode-go": { type: "oauth", access: "token" },
		}), { mode: 0o600 });
		const reader = new FileAuthJsonReader(join(dir, "auth.json"));
		assert.deepEqual(await reader.readOpenCodeGo(), { status: "unsupported" });
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("missing opencode-go entry is absent even when other providers exist", async () => {
	const dir = tempAgentDir();
	try {
		writeFileSync(join(dir, "auth.json"), JSON.stringify({
			"deepseek": { type: "api_key", key: "sk-deepseek" },
		}), { mode: 0o600 });
		const reader = new FileAuthJsonReader(join(dir, "auth.json"));
		assert.deepEqual(await reader.readOpenCodeGo(), { status: "absent" });
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("unreadable auth.json is reported without a secret in the message", async () => {
	const dir = tempAgentDir();
	try {
		writeFileSync(join(dir, "auth.json"), "{ not json", { mode: 0o600 });
		const reader = new FileAuthJsonReader(join(dir, "auth.json"));
		const result = await reader.readOpenCodeGo();
		assert.equal(result.status, "unreadable");
		assert.doesNotMatch(result.message, /sk-/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("the reader is read-only: auth.json is never created or rewritten", async () => {
	const dir = tempAgentDir();
	try {
		const reader = new FileAuthJsonReader(join(dir, "auth.json"));
		await reader.readOpenCodeGo();
		assert.equal(join(dir, "auth.json").includes("auth.json"), true);
		const { existsSync } = await import("node:fs");
		assert.equal(existsSync(join(dir, "auth.json")), false, "absent auth.json must not be created");
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});