// Deterministic Keychain write-settlement tests.
//
// The settlement state machine (settleKeychainWrite) is pinned with an
// in-memory child double: exactly one of {nonzero close, timeout, process
// error, stdin error} fails the write and settles it exactly once; a zero
// close succeeds. Later events after settlement (close after kill, close after
// spawn error) are no-ops. The secret never appears in the settled outcome,
// and a failed write is classified into a fixed safe message even when child
// stderr echoes the secret.

import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import test from "node:test";
import {
	classifyKeychainWriteFailure,
	settleKeychainWrite,
	type KeychainWriteChildLike,
	type KeychainWriteSettlement,
	type TimerLike,
} from "../src/storage/macos-keychain.ts";

const SYNTHETIC_SECRET = "sk-settlement-must-not-leak";

interface FakeTimerEntry {
	callback: () => void;
	ms: number;
}

class FakeTimers implements TimerLike {
	private readonly entries = new Map<number, FakeTimerEntry>();
	private nextId = 1;

	setTimeout(callback: () => void, ms: number): number {
		const id = this.nextId++;
		this.entries.set(id, { callback, ms });
		return id;
	}

	clearTimeout(handle: unknown): void {
		if (typeof handle === "number") this.entries.delete(handle);
	}

	get size(): number {
		return this.entries.size;
	}

	fireByDelay(ms: number): void {
		for (const [id, entry] of [...this.entries]) {
			if (entry.ms === ms) {
				this.entries.delete(id);
				entry.callback();
			}
		}
	}
}

class FakeStdin extends EventEmitter {
	endData: string | undefined;

	end(data: string | Buffer): void {
		// The real Writable accepts and buffers the payload; the fake records it
		// so tests can assert the secret traveled only into stdin.
		this.endData = String(data);
	}
}

class FakeKeychainChild implements KeychainWriteChildLike {
	readonly stdin = new FakeStdin();
	readonly stderr = new EventEmitter();
	private readonly emitter = new EventEmitter();
	killed: string | undefined;

	on(event: "error", listener: (error: unknown) => void): unknown;
	on(event: "close", listener: (code: number | null) => void): unknown;
	on(event: string, listener: (payload: never) => void): unknown {
		this.emitter.on(event as "error" | "close", listener as (...args: unknown[]) => void);
		return this;
	}

	kill(signal: string): void {
		this.killed = signal;
	}

	emitError(): void {
		this.emitter.emit("error", new Error("spawn failed"));
	}

	emitClose(code: number | null): void {
		this.emitter.emit("close", code);
	}

	emitStderr(text: string): void {
		this.stderr.emit("data", text);
	}
}

async function settleWith(child: FakeKeychainChild, timers: FakeTimers): Promise<KeychainWriteSettlement> {
	const outcome = settleKeychainWrite(child, SYNTHETIC_SECRET, 15_000, timers);
	// Run with no real timers: the injected FakeTimers drives timeouts.
	return await outcome;
}

test("a zero close succeeds and settles exactly once", async () => {
	const child = new FakeKeychainChild();
	const timers = new FakeTimers();

	const outcomePromise = settleWith(child, timers);
	child.emitClose(0);
	const outcome = await outcomePromise;

	assert.deepEqual(outcome, { ok: true, timedOut: false, status: 0, stderr: "" });
	assert.equal(child.stdin.endData, `${SYNTHETIC_SECRET}\n${SYNTHETIC_SECRET}\n`, "both stdin copies carry the secret only into stdin");
	assert.equal(timers.size, 0, "the settlement timer is cleared on success");
	assert.ok(!JSON.stringify(outcome).includes(SYNTHETIC_SECRET), "the outcome never exposes the secret");

	// Later events after settlement are no-ops.
	child.emitClose(1);
	child.emitError();
	assert.equal(timers.size, 0);
});

test("a nonzero close fails the write with the observed status, settled once", async () => {
	const child = new FakeKeychainChild();
	const timers = new FakeTimers();
	const outcomePromise = settleWith(child, timers);
	child.emitClose(44);
	const outcome = await outcomePromise;

	assert.equal(outcome.ok, false);
	assert.equal(outcome.status, 44);
	assert.equal(outcome.timedOut, false);

	// The failure classifies into a fixed safe message with the code.
	const failure = classifyKeychainWriteFailure(outcome.stderr, outcome.timedOut, outcome.status);
	assert.equal(failure.code, "io-error");
	assert.match(failure.message, /\(security 44\)/);
	assert.doesNotMatch(failure.message, /sk-settlement-must-not-leak/);

	child.emitClose(1);
	assert.equal(timers.size, 0, "only the first close settles");
});

test("a timeout kills the child, fails the write, and ignores the late close", async () => {
	const child = new FakeKeychainChild();
	const timers = new FakeTimers();
	const outcomePromise = settleWith(child, timers);

	assert.equal(timers.size, 1, "the settlement timer is armed");
	timers.fireByDelay(15_000);
	const outcome = await outcomePromise;

	assert.equal(outcome.ok, false);
	assert.equal(outcome.timedOut, true);
	assert.equal(child.killed, "SIGKILL", "the hung child is killed");

	// The late close (e.g. close right after kill) must not change the outcome.
	child.emitClose(0);
	assert.equal(timers.size, 0, "the timer was cleared at settlement");

	const failure = classifyKeychainWriteFailure(outcome.stderr, outcome.timedOut, outcome.status);
	assert.equal(failure.code, "timeout");
	assert.doesNotMatch(failure.message, /sk-settlement-must-not-leak/);
});

test("a spawn error fails the write and the subsequent close is a no-op", async () => {
	const child = new FakeKeychainChild();
	const timers = new FakeTimers();
	const outcomePromise = settleWith(child, timers);
	child.emitError();
	const outcome = await outcomePromise;

	assert.equal(outcome.ok, false);
	assert.equal(outcome.status, null);
	assert.equal(outcome.timedOut, false);
	assert.equal(timers.size, 0, "the timer is cleared when the error settles the write");

	// The spawn failure classifies as io-error with a fixed message (not null).
	const failure = classifyKeychainWriteFailure(outcome.stderr, outcome.timedOut, outcome.status);
	assert.equal(failure.code, "io-error");
	assert.doesNotMatch(failure.message, /null/);
	assert.doesNotMatch(failure.message, /sk-settlement-must-not-leak/);

	child.emitClose(0);
	child.emitClose(1);
});

test("a stdin error fails the write even when the child closes with zero", async () => {
	const child = new FakeKeychainChild();
	const timers = new FakeTimers();
	const outcomePromise = settleWith(child, timers);
	child.stdin.emit("error", new Error("stdin broken"));
	child.emitClose(0);
	const outcome = await outcomePromise;

	assert.equal(outcome.ok, false, "a stdin failure must not be masked by a zero exit");
	assert.equal(outcome.status, 0);
	assert.equal(timers.size, 0);
});

test("a synchronous stdin.end throw fails the write immediately and settles once", async () => {
	const child = new FakeKeychainChild();
	child.stdin.end = () => {
		throw new Error("EPIPE");
	};
	const timers = new FakeTimers();
	const outcomePromise = settleWith(child, timers);
	const outcome = await outcomePromise;

	assert.equal(outcome.ok, false);
	assert.equal(outcome.timedOut, false);
	assert.equal(timers.size, 0, "the timer is cleared at settlement");
	child.emitClose(0);
});

test("stderr captured during settlement is passed to classification but never returned raw", async () => {
	const child = new FakeKeychainChild();
	const timers = new FakeTimers();
	const outcomePromise = settleWith(child, timers);
	// The child echoes the secret into stderr before failing.
	child.emitStderr(`security: echoed payload ${SYNTHETIC_SECRET} for /Users/jane/login.keychain-db`);
	child.emitClose(1);
	const outcome = await outcomePromise;

	assert.ok(outcome.stderr.includes(SYNTHETIC_SECRET), "the settlement captures stderr for classification");
	const failure = classifyKeychainWriteFailure(outcome.stderr, outcome.timedOut, outcome.status);
	assert.doesNotMatch(failure.message, /sk-settlement-must-not-leak/, "raw stderr (including the secret) is never returned");
	assert.doesNotMatch(failure.message, /\/Users\//, "home paths are scrubbed from the failure");
	assert.doesNotMatch(failure.message, /jane/);
});

test("settlement is exact-once under a race of close and error", async () => {
	const child = new FakeKeychainChild();
	const timers = new FakeTimers();
	const outcomePromise = settleWith(child, timers);
	// Both fire in the same microtask order; whichever runs first settles.
	child.emitError();
	child.emitClose(0);
	const outcome = await outcomePromise;
	assert.equal(outcome.ok, false);
	assert.equal(timers.size, 0);

	const second = new FakeKeychainChild();
	const secondTimers = new FakeTimers();
	const secondOutcomePromise = settleWith(second, secondTimers);
	second.emitClose(3);
	second.emitError();
	const secondOutcome = await secondOutcomePromise;
	assert.equal(secondOutcome.ok, false);
	assert.equal(secondOutcome.status, 3, "the first close wins the settlement");
	assert.equal(secondTimers.size, 0);
});