// Slice 3 acceptance journey: masked account management without exposing keys.
//
// User outcome (ROADMAP Slice 3): on a pool with an auto-imported `default`,
// `/opencode add work` in the interactive TUI opens a masked custom input; the
// typed secret is never rendered or stored in command text, logs, or session
// output; confirm persists it through the SecretBackend then metadata under a
// stable full-UUID id; cancel stores nothing. RPC, JSON, and print modes refuse
// secret entry rather than falling back to visible input, and a visible
// trailing secret argument is refused everywhere.
//
// This suite drives the REAL extension (`createOpencodeGoRotationExtension`)
// through its registered `/opencode` command handler, modeling Pi's custom TUI
// component callback (`ctx.ui.custom()`, pi docs/tui.md) with a deterministic
// fake renderer/key stream (`test/support/slice3/masked-input-driver.ts`).
// Failure messages are deliberately secret-free: secret values are compared in
// memory with `assert.ok(cond, literalMessage)` and never serialized into
// proof/artifacts.
//
// Deferred lifecycle assertions (documented for executor-focused tests, kept
// out of this journey so the red is unambiguously the missing masked flow):
//   - rename preserves the UUID: `/opencode rename <old> <new>` must change
//     only `name`; the account id, backend secret key, and health-map entries
//     stay identical (assert id equality across before/after metadata and
//     backend).
//   - duplicate detection is in-memory only: re-adding the same secret under a
//     new name returns `duplicate`/refusal, takes no extra backend write, and
//     persists no fingerprint file (assert the `opencode-rotation/` directory
//     gains no new file beyond `accounts.json` and transient lock/tmp files).
//   - removal deletes the secret without silent metadata corruption: after
//     `remove`, metadata has no entry and the backend no longer holds the
//     secret; a failed backend delete (fake `rejectDeletes`) leaves metadata
//     removed plus a warning -- never a selectable metadata entry with
//     uncertain secret state.
//   - replacement requires confirmation: re-adding an existing secret/name must
//     confirm before overwriting, and without confirmation nothing changes.
//
// Red today: Slice 1's `/opencode add` refuses, so the TUI submit and cancel
// steps never open a masked component (assertions below fail). The refusal
// guards (non-TUI modes, visible trailing secret) already hold and stay green.

import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import {
	createSlice3Harness,
	typeMasked,
	submitMasked,
	cancelMasked,
	slice3Secret,
	isFullUuid,
	type Slice3Harness,
	type MaskedInputSession,
} from "./support/slice3/masked-input-driver.ts";

function allFrames(session: MaskedInputSession | undefined): string {
	return (session?.frames ?? []).map((frame) => frame.join("\n")).join("\n");
}

function notifications(harness: Slice3Harness): string {
	return harness.ui.notifications.map((n) => n.message).join("\n");
}

/** Assert the masked component never rendered the synthetic secret. */
function assertFramesSecretFree(session: MaskedInputSession, secret: string): void {
	const frames = allFrames(session);
	assert.ok(!frames.includes(secret), "rendered masked frames must never contain the typed secret");
}

/** Assert no notification, status, or error text contains the synthetic secret. */
function assertNotificationsSecretFree(harness: Slice3Harness, secret: string): void {
	const text = notifications(harness);
	assert.ok(!text.includes(secret), "notification/status text must never contain the typed secret");
}

test("masked /opencode add stores the secret with stable ids; frames, logs, status stay clean", async () => {
	const harness = createSlice3Harness({ seedDefault: true });
	const secret = slice3Secret("work");
	try {
		const ctx = harness.tuiCtx();
		const settled = harness.command("add work", ctx).then(
			(value) => ({ ok: true as const, value }),
			(error) => ({ ok: false as const, error }),
		);
		const session = await harness.waitForMaskedSession();

		// PRIMARY RED (today): the extension refuses instead of opening the masked flow.
		assert.ok(
			session !== undefined,
			"masks: /opencode add work in TUI mode must open a masked input component (it refused/ignored instead)",
		);

		typeMasked(session!, secret);
		submitMasked(session!);

		const result = await settled;
		assert.ok(result.ok, "the add command must settle cleanly after masked confirm");

		// The masked component had to redraw as keys arrived (proves typed input flowed).
		assert.ok(session!.frames.length >= 2, "masked component must re-render as keys are typed");

		// Secret-first, stable backend outcome.
		assert.equal(harness.backend.writes, 1, "exactly one backend write for the masked add");
		const stored = harness.backend.secrets();
		assert.equal(stored.size, 2, "backend holds the seeded default plus the new account");
		const workEntry = [...stored.entries()].find(([, value]) => value === secret);
		assert.ok(workEntry !== undefined, "backend must hold a secret equal to the submitted secret");
		assert.ok(isFullUuid(workEntry![0]), "backend secret must be keyed by a stable full UUID");

		// Metadata mirrors the backend under the same stable id.
		const pool = harness.readPool();
		assert.equal(pool.accounts.length, 2, "metadata holds the seeded default plus `work`");
		const work = pool.accounts.find((account) => account.name === "work");
		assert.equal(work !== undefined, true, "metadata must contain the added `work` account");
		assert.equal(work!.origin, "masked-input", "origin tracks the masked TUI path");
		assert.equal(work!.secretState, "present", "secret state reflects the stored secret");
		assert.equal(work!.id, workEntry![0], "metadata id and backend key must be the same stable UUID");
		assert.ok(Number.isFinite(work!.createdAt), "createdAt must be a finite epoch-ms timestamp");

		// The secret never reaches rendered frames, notifications, or the metadata file.
		assertFramesSecretFree(session!, secret);
		assertNotificationsSecretFree(harness, secret);
		const metadataText = readFileSync(harness.metadataPath, "utf8");
		assert.ok(!metadataText.includes(secret), "metadata must never contain the secret");

		// User-level lifecycle: status lists labels only -- never ids or keys.
		await harness.command("status", harness.tuiCtx());
		const status = harness.ui.notifications.at(-1)?.message ?? "";
		assert.ok(status.includes("default"), "status lists the existing account by label");
		assert.ok(status.includes("work"), "status lists the added account by label");
		assert.ok(!status.includes(workEntry![0]), "status shows labels only, never the stable UUID");
		assertNotificationsSecretFree(harness, secret);
	} finally {
		harness.cleanup();
	}
});

test("cancelling the masked /opencode add stores nothing", async () => {
	const harness = createSlice3Harness({ seedDefault: true });
	const secret = slice3Secret("cancel");
	try {
		const ctx = harness.tuiCtx();
		const settled = harness.command("add work", ctx).then(
			(value) => ({ ok: true as const, value }),
			(error) => ({ ok: false as const, error }),
		);
		const session = await harness.waitForMaskedSession();

		// RED (today): the masked component is never opened, so cancel cannot occur.
		assert.ok(
			session !== undefined,
			"masks: /opencode add work cancellation requires the masked input component (it was never opened)",
		);

		typeMasked(session!, secret);
		cancelMasked(session!);
		const result = await settled;
		assert.ok(result.ok, "the add command must settle cleanly after mask cancel");

		assert.equal(harness.backend.writes, 0, "cancelling must never write a secret to the backend");
		assert.equal(harness.backend.secrets().size, 1, "only the seeded default secret remains after cancel");
		const pool = harness.readPool();
		assert.equal(pool.accounts.length, 1, "cancelling must not add an account to metadata");
		assert.equal(pool.accounts.some((account) => account.name === "work"), false, "no `work` account after cancel");
		assertFramesSecretFree(session!, secret);
		assertNotificationsSecretFree(harness, secret);
	} finally {
		harness.cleanup();
	}
});

test("rpc/json/print modes refuse secret entry: no masked prompt, no storage", async () => {
	for (const mode of ["rpc", "json", "print"] as const) {
		const harness = createSlice3Harness({ seedDefault: true });
		try {
			await harness.command("add work", harness.nonTuiCtx(mode));
			assert.equal(harness.ui.customCalls, 0, `${mode} add must not attempt a masked input component`);
			assert.equal(harness.backend.writes, 0, `${mode} add must not store a secret`);
			assert.equal(harness.readPool().accounts.length, 1, `${mode} add must not change metadata`);
			assert.ok(
				harness.ui.notifications.some((n) => /(refus|masked|not available)/i.test(n.message)),
				`${mode} add must refuse secret entry with feedback instead of falling back to visible input`,
			);
		} finally {
			harness.cleanup();
		}
	}
});

test("a visible trailing secret argument is refused even in TUI mode", async () => {
	const harness = createSlice3Harness({ seedDefault: true });
	const visible = slice3Secret("visible");
	try {
		// Deliberate visible-input refusal case: the only place a secret is placed
		// in command args. Guarded so the refusal is verified without a masked prompt.
		await harness.command(`add work ${visible}`, harness.tuiCtx());
		assert.equal(harness.ui.customCalls, 0, "visible secret args must be refused before any masked prompt");
		assert.equal(harness.ui.lastSession, undefined, "no masked component may be opened for a visible secret arg");
		assert.equal(harness.backend.writes, 0, "visible secret args must not reach the backend");
		assert.equal(harness.backend.secrets().size, 1, "only the seeded default secret remains");
		assert.equal(harness.readPool().accounts.length, 1, "visible secret args must not change metadata");
		assert.ok(
			harness.ui.notifications.some((n) => /(refus|masked|not available)/i.test(n.message)),
			"visible secret args must be refused with feedback",
		);
		assertNotificationsSecretFree(harness, visible);
	} finally {
		harness.cleanup();
	}
});
