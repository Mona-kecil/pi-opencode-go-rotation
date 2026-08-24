// Auto-import rollback discipline (permanent regression tests).
//
// The Slice 1 lifecycle ordering is: write the secret first, then add metadata.
// When metadata persistence fails -- either a real write failure or a lost
// adoption race against another process -- the newly written backend item must
// be deleted exactly once, and the adoption must never be reported as
// successful. A successful adoption must never delete.

import assert from "node:assert/strict";
import test from "node:test";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { tmpdir } from "node:os";
import type { MetadataRepository, PoolMetadata } from "../src/contracts.ts";
import { readMetadataFile } from "../src/storage/metadata.ts";
import { createSecureHarness } from "./support/extension-harness.ts";
import { FakeSecretBackend } from "./support/fake-secret-backend.ts";

function syntheticKey(purpose: string): string {
	return `sk-rollback-${purpose}-${randomBytes(8).toString("hex")}`;
}

/** Repository whose update() always fails after a successful read. */
class FailingUpdateRepository implements MetadataRepository {
	readonly path: string;

	constructor(path: string) {
		this.path = path;
	}

	async read(): Promise<Readonly<PoolMetadata>> {
		return readMetadataFile(this.path);
	}

	async update<T>(): Promise<{ metadata: Readonly<PoolMetadata>; result: T }> {
		throw new Error("simulated metadata persistence failure");
	}
}

test("a metadata update failure deletes the newly written backend item exactly once and reports no success", async () => {
	const key = syntheticKey("meta-fail");
	const harness = createSecureHarness({
		authJsonKey: key,
		repository: new FailingUpdateRepository(join(tmpdir(), "unused")),
	});
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);

		assert.equal(harness.backend.writes, 1, "the secret was written before the metadata step");
		assert.equal(harness.backend.deletes, 1, "the rollback deletes the newly written item exactly once");
		assert.equal(harness.backend.secrets().size, 0, "no orphan secret remains in the backend");
		assert.equal(harness.recorder.setCount, 0, "a failed adoption never applies a runtime credential");

		const notes = harness.state.notifications.join("\n");
		assert.match(notes, /failed to persist pool metadata/, "the metadata failure is reported");
		assert.match(notes, /No managed account was created/, "no managed account claim");
		assert.doesNotMatch(notes, /imported persistent OpenCode Go credential/, "never reported as successful");
		assert.doesNotMatch(notes, /sk-rollback-meta-fail/, "no secret material in the report");

		// A later session on the (still empty) pool retries adoption; the retry
		// must not be polluted by the previous rollback state.
		await harness.pi.emit("session_start", { reason: "reload" }, harness.ctx);
		assert.equal(harness.backend.writes, 2, "retry adopts once more");
		assert.equal(harness.backend.deletes, 2, "the retry's failure rolls back exactly once again");
	} finally {
		harness.cleanup();
	}
});

test("a lost adoption race deletes the losing process's item exactly once, the winner's item survives", async () => {
	const agentDir = join(tmpdir(), `opencode-rollback-race-${randomBytes(6).toString("hex")}`);
	const key = syntheticKey("race");
	const shared = new FakeSecretBackend();
	const first = createSecureHarness({ agentDir, authJsonKey: key, backendOverride: shared });
	const second = createSecureHarness({ agentDir, backendOverride: shared });
	try {
		// Two extension instances (two Pi processes) share one agent dir and one
		// backend; both start on an empty pool. The metadata lock serializes the
		// adoption transaction: exactly one process wins.
		await Promise.all([
			first.pi.emit("session_start", { reason: "start" }, first.ctx),
			second.pi.emit("session_start", { reason: "start" }, second.ctx),
		]);

		const pool = first.readPool();
		assert.equal(pool.accounts.length, 1, "exactly one adoption wins the race");
		assert.equal(pool.accounts[0].name, "default");

		assert.equal(shared.writes, 2, "both processes wrote their candidate secret");
		assert.equal(shared.deletes, 1, "the losing process deleted its item exactly once");
		assert.equal(shared.secrets().size, 1, "only the winner's managed copy survives");

		const firstNotes = first.state.notifications.join("\n");
		const secondNotes = second.state.notifications.join("\n");
		const importReports = [firstNotes, secondNotes].filter((notes) => /imported persistent OpenCode Go credential/.test(notes));
		assert.equal(importReports.length, 1, "exactly one process reports the successful import");
		assert.doesNotMatch(firstNotes + secondNotes, /sk-rollback-race/, "no secret material from either process");
	} finally {
		first.cleanup();
		second.cleanup();
	}
});

test("a successful adoption never calls backend.delete", async () => {
	const key = syntheticKey("success");
	const harness = createSecureHarness({ authJsonKey: key });
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);

		assert.equal(harness.backend.writes, 1);
		assert.equal(harness.backend.deletes, 0, "successful adoption must not delete the managed copy");
		assert.equal(harness.backend.secrets().size, 1);
		assert.equal(harness.recorder.setCount, 1, "the adopted credential is applied");

		// All-unavailable pools and unrelated removes never roll this adoption back.
		await harness.pi.emit("before_provider_request", {}, harness.ctx);
		assert.equal(harness.backend.deletes, 0);
	} finally {
		harness.cleanup();
	}
});

test("an adoption whose secret write fails never reaches metadata and never deletes", async () => {
	const harness = createSecureHarness({ authJsonKey: syntheticKey("write-fail") });
	harness.backend.behavior.rejectWrites = "keychain exploded";
	try {
		await harness.pi.emit("session_start", { reason: "start" }, harness.ctx);

		assert.equal(harness.backend.writes, 1, "the write was attempted and rejected by the backend");
		assert.equal(harness.backend.deletes, 0, "nothing was stored, so nothing is deleted");
		assert.equal(harness.recorder.setCount, 0);
		const notes = harness.state.notifications.join("\n");
		assert.match(notes, /failed to store the persistent credential/, "the write failure is reported");
		assert.doesNotMatch(notes, /sk-rollback-write-fail/);
	} finally {
		harness.cleanup();
	}
});