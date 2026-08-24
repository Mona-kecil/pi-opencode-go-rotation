// Focused Keychain contract tests: child argv and stdin discipline and error
// classification/sanitization. The real write/read/delete round-trip against
// the actual Keychain is exercised by the acceptance journey; these tests pin
// the boundaries the journey cannot prove (no secret in argv, missing vs
// denied/locked, no home paths in messages).

import assert from "node:assert/strict";
import test from "node:test";
import { newAccountId } from "../src/contracts.ts";
import {
	buildKeychainAddArgs,
	classifyKeychainReadFailure,
	classifyKeychainWriteFailure,
	KeychainWriteError,
	KEYCHAIN_SERVICE,
} from "../src/storage/macos-keychain.ts";
import { validateSecret, SecretValidationError } from "../src/storage/secret-backend.ts";

test("keychain service and account contract: service is exact; account is the full UUID", () => {
	assert.equal(KEYCHAIN_SERVICE, "pi-opencode-go-rotation");
	const id = newAccountId();
	const args = buildKeychainAddArgs(id);
	assert.equal(args[0], "add-generic-password");
	assert.equal(args[args.indexOf("-a") + 1], id, "argv carries the account UUID");
	assert.equal(args[args.indexOf("-s") + 1], KEYCHAIN_SERVICE);
	assert.equal(args.at(-1), "-w", "the -w stdin prompt flag must be the final option");
	assert.ok(args.includes("-U"), "update flag keeps re-import idempotent");
});

test("keychain write argv never contains the secret", () => {
	const secret = "sk-secret-that-must-never-appear-in-argv";
	const args = buildKeychainAddArgs(newAccountId());
	assert.equal(args.some((arg) => arg.includes(secret)), false);
	assert.equal(JSON.stringify(args).includes(secret), false);
	// No value-carrying password flag is present to leak into process listings.
	assert.equal(args.includes("-p"), false);
});

test("secret validation rejects empty, multiline, and whitespace-bearing secrets", () => {
	assert.doesNotThrow(() => validateSecret("sk-valid-123"));
	assert.throws(() => validateSecret(""), SecretValidationError);
	assert.throws(() => validateSecret("sk-one\ntwo"), SecretValidationError);
	assert.throws(() => validateSecret(" sk-leading"), SecretValidationError);
	assert.throws(() => validateSecret("sk-trailing "), SecretValidationError);
	assert.throws(() => validateSecret("sk-tab\tkey"), SecretValidationError);
	assert.throws(() => validateSecret("sk\u200bzero-width"), SecretValidationError);
});

test("read classification distinguishes missing from denied and locked", () => {
	const missing = classifyKeychainReadFailure(
		"security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.",
		false,
		44,
	);
	assert.deepEqual(missing, { status: "missing" });

	const locked = classifyKeychainReadFailure(
		"security: SecKeychainCopyContent: User interaction is not allowed",
		false,
		0,
	);
	assert.equal(locked.status, "unreadable");
	assert.equal(locked.code, "locked");
	assert.doesNotMatch(locked.message, /Users\//);

	const denied = classifyKeychainReadFailure(
		"security: SecKeychainCopyContent: The user name or passphrase you entered is not correct.",
		false,
		-25293,
	);
	assert.equal(denied.status, "unreadable");
	assert.equal(denied.code, "access-denied");

	// A hung invocation is classified as locked, never as missing.
	const hung = classifyKeychainReadFailure("", true, null);
	assert.equal(hung.status, "unreadable");
	assert.equal(hung.code, "locked");
});

test("sanitized messages never contain home paths or raw command payloads", () => {
	const failure = classifyKeychainReadFailure(
		"security: unable to access /Users/someone/Library/Keychains/login.keychain-db (tofu error)",
		false,
		1,
	);
	assert.equal(failure.status, "unreadable");
	if (failure.status !== "unreadable") throw new Error("unreachable");
	assert.doesNotMatch(failure.message, /\/Users\//);
	assert.doesNotMatch(failure.message, /somekey/);
	assert.doesNotMatch(failure.message, /login\.keychain-db/);
	assert.ok(failure.message.length < 200);

	const denied = classifyKeychainReadFailure(
		"security: SecKeychainCopyContent: The user name or passphrase you entered is not correct. (for /Users/someone/...)",
		false,
		-25293,
	);
	assert.equal(denied.status, "unreadable");
	if (denied.status !== "unreadable") throw new Error("unreachable");
	assert.equal(denied.code, "access-denied");
	assert.doesNotMatch(denied.message, /\/Users\//);
});

// --- Write failure classification -------------------------------------------
//
// Raw child stderr is never returned from a failed write: it may echo
// arbitrary data (including the secret itself). These tests pin the fixed safe
// messages/codes, including the synthetic-secret, home-path, and nonzero-exit
// cases.

test("write failure classification returns fixed safe messages, never raw stderr", () => {
	const syntheticSecret = "sk-write-secret-that-must-not-leak";
	const failure = classifyKeychainWriteFailure(
		`security: could not store item for /Users/jane/Library/Keychains/login.keychain-db; echoed payload ${syntheticSecret}`,
		false,
		44,
	);
	assert.ok(failure instanceof KeychainWriteError, "writes throw the typed KeychainWriteError");
	assert.equal(failure.code, "io-error");
	assert.doesNotMatch(failure.message, /sk-write-secret-that-must-not-leak/, "a secret echoed by child stderr must never be returned");
	assert.doesNotMatch(failure.message, /\/Users\//, "home paths must never be returned");
	assert.doesNotMatch(failure.message, /login\.keychain-db/, "raw command payloads must never be returned");
	assert.doesNotMatch(failure.message, /jane/, "account-like names from stderr must never be returned");
	assert.ok(failure.message.length < 200, "messages stay short and fixed");
});

test("write failure classification maps interaction and auth failures to fixed codes", () => {
	const locked = classifyKeychainWriteFailure("security: User interaction is not allowed", false, 0);
	assert.equal(locked.code, "locked");
	assert.equal(locked.message, "Keychain access is not allowed for this process; the secret was not stored");

	const denied = classifyKeychainWriteFailure(
		"security: The user name or passphrase you entered is not correct.",
		false,
		-25293,
	);
	assert.equal(denied.code, "access-denied");
	assert.equal(denied.message, "Keychain access denied; the secret was not stored");
});

test("write failure classification: a nonzero exit is a failure with a fixed message", () => {
	const failure = classifyKeychainWriteFailure("", false, 1);
	assert.ok(failure instanceof KeychainWriteError);
	assert.equal(failure.code, "io-error");
	assert.match(failure.message, /\(security 1\)/);
	assert.doesNotMatch(failure.message, /status null/);
});

test("write failure classification: timeout and spawn failure are distinct fixed results", () => {
	const timeout = classifyKeychainWriteFailure("", true, null);
	assert.equal(timeout.code, "timeout");
	assert.match(timeout.message, /did not respond/);

	const spawnFailure = classifyKeychainWriteFailure("", false, null);
	assert.equal(spawnFailure.code, "io-error");
	assert.doesNotMatch(spawnFailure.message, /null/);
});
