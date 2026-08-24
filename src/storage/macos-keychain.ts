// macOS Keychain generic-password backend (Slice 1).
//
// Security invariants:
//   - The service is exactly `pi-opencode-go-rotation`; the account is the full
//     AccountId UUID. Child argv (`/usr/bin/security`) contains only the
//     service and account -- never the secret. Writes send the secret through
//     child stdin (`-w` as the final option reads password+retype from stdin).
//   - The secret never appears in argv, stdout-forwarded data, logs, thrown
//     errors, or returned messages. `find-generic-password -w` stdout is
//     consumed in memory and never logged.
//   - Read failures are classified: a missing item is `missing`; access denial
//     and locked/interaction-required storage are `unreadable` with a safe code.
//   - Write failures settle exactly once across timeout/error/close and are
//     classified into fixed safe messages/codes; raw child stderr is never
//     returned (it may echo arbitrary data), so no secret or absolute home path
//     can leak.

import { spawn, spawnSync } from "node:child_process";
import { type AccountId, type SecretBackend, type SecretReadResult } from "../contracts.ts";
import { validateSecret } from "./secret-backend.ts";

export const KEYCHAIN_SERVICE = "pi-opencode-go-rotation";

// Human home path scrubbing: `security` errors occasionally embed the keychain
// file path (e.g. /Users/jane/Library/Keychains/login.keychain-db). Messages
// must never expose absolute home paths, so the home prefix is stripped.
const HOME_PREFIX_RE = /\/Users\/[^/]+/g;

const SECURITY_BIN = "/usr/bin/security";
const OP_TIMEOUT_MS = 15_000;

function sanitizeMessage(raw: string): string {
	return raw.replace(HOME_PREFIX_RE, "~").replace(/\s+/g, " ").trim();
}

/** argv for a stdin-fed generic-password add/update. Contains no secret. */
export function buildKeychainAddArgs(accountId: AccountId, service: string = KEYCHAIN_SERVICE): string[] {
	return ["add-generic-password", "-a", accountId, "-s", service, "-U", "-w"];
}

/**
 * Classify a failed `find-generic-password` result. Pure function over the
 * command's stderr text and liveness, so the missing-vs-denied-vs-locked
 * decision is unit-testable without touching the real Keychain. An item that
 * does not exist is `missing`; every denial or lock is `unreadable`.
 */
export function classifyKeychainReadFailure(
	stderr: string,
	timedOut: boolean,
	status: number | null,
): Extract<SecretReadResult, { status: "missing" } | { status: "unreadable" }> {
	if (timedOut) {
		return {
			status: "unreadable",
			code: "locked",
			message: "The Keychain did not respond; it may be locked",
		};
	}
	const text = `${stderr ?? ""} status ${status ?? ""}`;
	if (/could not be found|item not found/i.test(text)) {
		return { status: "missing" };
	}
	if (/user interaction is not allowed|interaction not allowed|canceled by user|the user canceled/i.test(text)) {
		return { status: "unreadable", code: "locked", message: "Keychain access is not allowed for this process" };
	}
	if (/not correct|auth.?failed|errSecAuthFailed|access.?denied/i.test(text)) {
		return { status: "unreadable", code: "access-denied", message: "Keychain access denied" };
	}
	return {
		status: "unreadable",
		code: "io-error",
		message: sanitizeMessage(`Keychain lookup failed${typeof status === "number" ? ` (security ${status})` : ""}`),
	};
}

export type KeychainWriteFailureCode = "locked" | "access-denied" | "io-error" | "timeout";

/** A failed Keychain write with a fixed, safe machine-readable code. */
export class KeychainWriteError extends Error {
	readonly code: KeychainWriteFailureCode;

	constructor(code: KeychainWriteFailureCode, message: string) {
		super(message);
		this.name = "KeychainWriteError";
		this.code = code;
	}
}

/**
 * Classify a failed `security add-generic-password` write. Pure function over
 * the command's liveness, exit status, and stderr *pattern* -- never the stderr
 * content. Raw child stderr may echo arbitrary data (including the secret), so
 * every result is a fixed safe message plus a code; the secret, absolute home
 * paths, and command payloads are never returned.
 */
export function classifyKeychainWriteFailure(
	stderr: string,
	timedOut: boolean,
	status: number | null,
): KeychainWriteError {
	if (timedOut) {
		return new KeychainWriteError("timeout", "The Keychain did not respond in time; the secret was not stored");
	}
	const text = `${stderr ?? ""} status ${status ?? ""}`;
	if (/user interaction is not allowed|interaction not allowed|canceled by user|the user canceled/i.test(text)) {
		return new KeychainWriteError("locked", "Keychain access is not allowed for this process; the secret was not stored");
	}
	if (/not correct|auth.?failed|errSecAuthFailed|access.?denied/i.test(text)) {
		return new KeychainWriteError("access-denied", "Keychain access denied; the secret was not stored");
	}
	return new KeychainWriteError(
		"io-error",
		`Keychain write failed${typeof status === "number" ? ` (security ${status})` : ""}; the secret was not stored`,
	);
}

// --- Settled write plumbing -------------------------------------------------
//
// The write settlement state machine is extracted (rather than embedded in the
// `security` spawn) so its exact-once semantics are pinned by deterministic
// tests with an in-memory child double. Exactly one of {nonzero close, timeout,
// process error, stdin error} fails the write and settles it once; zero close
// with no process/stdin failure succeeds. The secret travels only into
// `stdin.end()`. The settled outcome carries the captured stderr text and the
// exit status for later *pattern-only* classification -- it is never logged and
// never exposes the secret.

export interface KeychainWriteChildLike {
	on(event: "error", listener: (error: unknown) => void): unknown;
	on(event: "close", listener: (code: number | null) => void): unknown;
	kill(signal: string | number | undefined): unknown;
	stdin: {
		on(event: "error", listener: () => void): unknown;
		end(data: string): void;
	};
	stderr: {
		on(event: "data", listener: (chunk: string | Buffer) => void): unknown;
	};
}

export interface TimerLike {
	setTimeout(callback: () => void, ms: number): unknown;
	clearTimeout(handle: unknown): void;
}

const DEFAULT_SETTLEMENT_TIMERS: TimerLike = {
	setTimeout: (callback, ms) => setTimeout(callback, ms),
	clearTimeout: (handle) => clearTimeout(handle as Parameters<typeof clearTimeout>[0]),
};

export interface KeychainWriteSettlement {
	readonly ok: boolean;
	readonly timedOut: boolean;
	readonly status: number | null;
	readonly stderr: string;
}

/**
 * Settle one `security add-generic-password` write exactly once across
 * timeout/process-error/stdin-error/close, and return the outcome for pattern
 * classification. The returned value never contains the secret. `timers` is
 * injectable for deterministic tests.
 */
export function settleKeychainWrite(
	child: KeychainWriteChildLike,
	secret: string,
	timeoutMs: number,
	timers: TimerLike = DEFAULT_SETTLEMENT_TIMERS,
): Promise<KeychainWriteSettlement> {
	return new Promise((resolve) => {
		let stderr = "";
		let timedOut = false;
		let status: number | null = null;
		let stdinFailed = false;
		let settled = false;

		// Exactly one settlement wins across timeout/error/close; later events
		// (close after kill, close after spawn error) are no-ops.
		const settle = (ok: boolean): void => {
			if (settled) return;
			settled = true;
			timers.clearTimeout(timer);
			resolve({ ok, timedOut, status, stderr });
		};

		child.stderr.on("data", (chunk) => { stderr += String(chunk); });
		child.stdin.on("error", () => { stdinFailed = true; });

		const timer = timers.setTimeout(() => {
			timedOut = true;
			child.kill("SIGKILL");
			settle(false);
		}, timeoutMs);

		child.on("error", () => {
			// Spawn failure (missing binary, EACCES, ...): the subsequent close
			// event is ignored because `settled` is already set.
			settle(false);
		});
		child.on("close", (code) => {
			status = code;
			settle(code === 0 && !stdinFailed);
		});

		// `security ... -w` (final option) reads the password and the retype
		// from stdin, each terminated by a newline. Two copies confirm a match.
		// The secret travels only through stdin.
		try {
			child.stdin.end(`${secret}\n${secret}\n`);
		} catch {
			stdinFailed = true;
			settle(false);
		}
	});
}

export class MacosKeychainBackend implements SecretBackend {
	readonly service: string;

	constructor(service: string = KEYCHAIN_SERVICE) {
		this.service = service;
	}

	async read(accountId: AccountId): Promise<SecretReadResult> {
		const result = spawnSync(
			SECURITY_BIN,
			["find-generic-password", "-s", this.service, "-a", accountId, "-w"],
			{ encoding: "utf8", timeout: OP_TIMEOUT_MS },
		);

		if (result.status !== 0 || result.error) {
			const timedOut = result.error !== undefined
				&& (result.error as NodeJS.ErrnoException).code === "ETIMEDOUT";
			return classifyKeychainReadFailure(result.stderr ?? "", timedOut, result.status);
		}
		const value = String(result.stdout ?? "");
		const secret = value.replace(/\r?\n$/, "");
		if (secret.length === 0) {
			return { status: "missing" };
		}
		return { status: "ok", secret };
	}

	async write(accountId: AccountId, secret: string): Promise<void> {
		validateSecret(secret);
		const args = buildKeychainAddArgs(accountId, this.service);
		const outcome = await settleKeychainWrite(
			spawn(SECURITY_BIN, args, { stdio: ["pipe", "ignore", "pipe"] }),
			secret,
			OP_TIMEOUT_MS,
		);

		if (!outcome.ok) {
			// The prompts ("password data for new item:") are the only stderr
			// content we may see; classification matches patterns only and never
			// echoes raw stderr, a secret, or a path.
			throw classifyKeychainWriteFailure(outcome.stderr, outcome.timedOut, outcome.status);
		}
	}

	async delete(accountId: AccountId): Promise<void> {
		const result = spawnSync(
			SECURITY_BIN,
			["delete-generic-password", "-s", this.service, "-a", accountId],
			{ encoding: "utf8", timeout: OP_TIMEOUT_MS },
		);
		if (result.status === 0) return;
		// Deleting a missing item is harmless (the secret is already gone).
		const err = `${result.stderr ?? ""} status ${result.status ?? ""}`;
		if (/could not be found|item not found/i.test(err)) return;
		if (result.error) {
			throw new Error("Keychain delete failed");
		}
		throw new Error(`Keychain delete failed${typeof result.status === "number" ? ` (security ${result.status})` : ""}`);
	}
}
