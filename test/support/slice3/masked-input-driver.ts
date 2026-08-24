// Slice 3 acceptance harness: deterministic masked-input driver.
//
// Models Pi's custom TUI component callbacks -- `ctx.ui.custom()` documented in
// pi docs/tui.md -- with a fake renderer and key stream, so the `/opencode add`
// masked flow can be driven end-to-end through the real extension command
// boundary without a terminal. Rendered frames are recorded on every redraw and
// asserted to never contain the synthetic secret; the plaintext secret only
// ever crosses the in-memory `done(value)` callback (exactly where a real
// masked component resolves) and the SecretBackend, never a frame or log.
//
// Key contract frozen here (the executor must satisfy it):
//   - In `tui` mode, `/opencode add <name>` opens a masked input through
//     `ctx.ui.custom(...)`. The component receives keyboard input through
//     `handleInput(data)` using the `@earendil-works/pi-tui` key identifiers
//     (`Key.enter` = "enter", `Key.escape` = "escape", printable chars as-is).
//     On confirm it calls `done(secret)` with the plaintext value; on cancel it
//     calls `done(null)`. Pi never sees a single keystroke of the secret.
//   - In `rpc`, `json`, and `print` modes the add command refuses: it must not
//     attempt `ctx.ui.custom`, must not store anything, and must not echo key
//     material.
//   - A visible trailing secret argument (`/opencode add <name> <secret>`) is
//     refused in every mode, even in `tui`.

import { randomBytes, randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI, ExtensionCommandContext, ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { PoolMetadata } from "../../../src/contracts.ts";
import { newAccountId } from "../../../src/contracts.ts";
import { createEmptyMetadata, getMetadataPath, readMetadataFile } from "../../../src/storage/metadata.ts";
import { FileMetadataRepository } from "../../../src/storage/repository.ts";
import { FakeClock, FakeTimers } from "../fake-clock.ts";
import { FakeSecretBackend } from "../fake-secret-backend.ts";
import { FakePiHost, RuntimeRecorder } from "../extension-harness.ts";
import { createOpencodeGoRotationExtension } from "../../../src/index.ts";

export const TERMINAL_WIDTH = 80;

/** Shape of a Pi custom TUI component (see pi docs/tui.md). */
export interface MaskedComponent {
	render(width: number): string[];
	handleInput?(data: string): void;
	invalidate?(): void;
}

/** A live masked-input session: component, recorded render frames, and the done() value. */
export interface MaskedInputSession {
	component: MaskedComponent;
	/** Every rendered frame this session (plain text lines at TERMINAL_WIDTH). */
	readonly frames: string[][];
	/** Value passed to done(): plaintext secret on confirm, null on cancel. */
	result: unknown;
	doneCalled: boolean;
	/** Re-render and record another frame (the real TUI redraws after input). */
	redraw(): void;
}

/**
 * Deterministic fake for Pi's UI context. `notify()` accumulates messages;
 * `custom()` is the custom-component bridge modeled on `ctx.ui.custom()`.
 */
export class RecordingUi {
	readonly notifications: Array<{ message: string; level: "info" | "warning" | "error" }> = [];
	/** Non-TUI modes set this false so a masked attempt throws (no interactive UI). */
	customEnabled = true;
	customCalls = 0;
	private latest: MaskedInputSession | undefined;

	notify(message: string, level: "info" | "warning" | "error"): void {
		this.notifications.push({ message, level });
	}

	/** Model of Pi's `ctx.ui.custom<T>(factory)` for a masked input component. */
	custom(
		factory: (
			tui: { requestRender(): void },
			theme: unknown,
			keybindings: unknown,
			done: (value: unknown) => void,
		) => MaskedComponent,
	): Promise<unknown> {
		this.customCalls++;
		if (!this.customEnabled) {
			return Promise.reject(new Error("masked input is unavailable in this non-TUI mode"));
		}
		let resolve!: (value: unknown) => void;
		const promise = new Promise<unknown>((res) => {
			resolve = res;
		});
		const session: MaskedInputSession = {
			component: undefined as unknown as MaskedComponent,
			frames: [],
			result: undefined,
			doneCalled: false,
			redraw: () => this.captureFrame(session),
		};
		const done = (value: unknown): void => {
			if (session.doneCalled) return; // guard against duplicate keys after settle
			session.doneCalled = true;
			session.result = value;
			resolve(value);
		};
		const component = factory(
			{ requestRender: () => { /* real Pi redraws on demand; frames are captured by the driver */ } },
			makeFakeTheme(),
			{},
			done,
		);
		session.component = component;
		this.captureFrame(session);
		this.latest = session;
		return promise;
	}

	get lastSession(): MaskedInputSession | undefined {
		return this.latest;
	}

	private captureFrame(session: MaskedInputSession): void {
		try {
			session.frames.push(session.component.render(TERMINAL_WIDTH));
		} catch {
			session.frames.push([]);
		}
	}
}

/** Permissive theme stub: any theme method returns the last string argument. */
function makeFakeTheme(): unknown {
	return new Proxy({}, {
		get:
			() =>
			(...args: unknown[]): string => {
				for (let index = args.length - 1; index >= 0; index--) {
					const value = args[index];
					if (typeof value === "string" || typeof value === "number") return String(value);
				}
				return "";
			},
	});
}

/** Drive printable keystrokes into the masked component and record redraws. */
export function typeMasked(session: MaskedInputSession, text: string): void {
	for (const char of text) {
		session.component.handleInput?.(char);
		session.redraw();
	}
}

/** Press Enter on the masked component (matchesKey(data, Key.enter)). */
export function submitMasked(session: MaskedInputSession): void {
	session.component.handleInput?.("enter");
	session.redraw();
}

/** Press Escape on the masked component (matchesKey(data, Key.escape)). */
export function cancelMasked(session: MaskedInputSession): void {
	session.component.handleInput?.("escape");
	session.redraw();
}

export interface Slice3HarnessOptions {
	/** Seed a managed `default` account (the roadmap's auto-imported starting pool). */
	seedDefault?: boolean;
	/** Alternative backend (shared-store tests). */
	backend?: FakeSecretBackend;
	/** Reuse an existing agent directory; cleanup is skipped. */
	agentDir?: string;
}

export interface Slice3Harness {
	pi: FakePiHost;
	ui: RecordingUi;
	backend: FakeSecretBackend;
	clock: FakeClock;
	timers: FakeTimers;
	agentDir: string;
	metadataPath: string;
	/** The registered `/opencode` command handler (the extension command boundary). */
	commandHandler: (args: string, ctx: ExtensionCommandContext) => unknown;
	/** Invoke the handler and await settlement. */
	command(args: string, ctx: ExtensionCommandContext): Promise<unknown>;
	readPool(): Readonly<PoolMetadata>;
	tuiCtx(): ExtensionCommandContext;
	nonTuiCtx(mode: "rpc" | "json" | "print"): ExtensionCommandContext;
	/** Resolve once a masked-input component has been requested (bounded poll). */
	waitForMaskedSession(timeoutMs?: number): Promise<MaskedInputSession | undefined>;
	cleanup(): void;
}

export function createSlice3Harness(options: Slice3HarnessOptions = {}): Slice3Harness {
	const agentDir = options.agentDir ?? mkdtempSync(join(tmpdir(), "pi-slice3-"));
	const ownsAgentDir = options.agentDir === undefined;
	mkdirSync(join(agentDir, "opencode-rotation"), { recursive: true, mode: 0o700 });
	const metadataPath = getMetadataPath(agentDir);

	const backend = options.backend ?? new FakeSecretBackend();
	const timers = new FakeTimers();
	const clock = new FakeClock();
	const ui = new RecordingUi();

	if (options.seedDefault) {
		// Roadmap step 1: begin with an auto-imported `default` account.
		const defaultId = newAccountId();
		const meta = createEmptyMetadata();
		meta.accounts.push({
			id: defaultId,
			name: "default",
			createdAt: 1_724_800_000_000,
			origin: "auth-json",
			secretState: "present",
		});
		meta.activeAccountId = defaultId;
		writeFileSync(metadataPath, `${JSON.stringify(meta, null, 2)}\n`, { mode: 0o600 });
		backend.seed(defaultId, `sk-slice3-default-${randomBytes(8).toString("hex")}`);
	} else {
		writeFileSync(metadataPath, `${JSON.stringify(createEmptyMetadata(), null, 2)}\n`, { mode: 0o600 });
	}

	const recorder = new RuntimeRecorder();
	const pi = new FakePiHost();
	createOpencodeGoRotationExtension({
		timers,
		clock,
		fetch: async () => ({ ok: false, status: 404, json: async () => ({}) }),
		repository: new FileMetadataRepository(metadataPath),
		secretBackend: backend,
		credentialReader: { readOpenCodeGo: async () => ({ status: "absent" } as const) },
	})(pi as unknown as ExtensionAPI);

	const registered = pi.commands.get("opencode");
	if (!registered) throw new Error("slice 3 harness: /opencode command was not registered by the extension");
	const commandHandler = (args: string, ctx: ExtensionCommandContext) => registered.handler(args, ctx);

	const nonTuiModes = new Set(["rpc", "json", "print"]);

	function buildCtx(mode: "tui" | "rpc" | "json" | "print"): ExtensionCommandContext {
		if (nonTuiModes.has(mode)) ui.customEnabled = false;
		const ctx = {
			mode,
			hasUI: mode === "tui" || mode === "rpc",
			cwd: agentDir,
			ui: ui as unknown as ExtensionCommandContext["ui"],
			modelRegistry: { runtime: recorder.store },
			model: { provider: "opencode-go", baseUrl: "https://example.test/opencode" },
			isIdle: () => true,
			abort: () => {},
		} as unknown as ExtensionCommandContext;
		return ctx;
	}

	return {
		pi,
		ui,
		backend,
		clock,
		timers,
		agentDir,
		metadataPath,
		commandHandler,
		command: async (args, ctx) => commandHandler(args, ctx),
		readPool: () => readMetadataFile(metadataPath),
		tuiCtx: () => buildCtx("tui"),
		nonTuiCtx: (mode) => buildCtx(mode),
		waitForMaskedSession: async (timeoutMs = 2_000) => {
			const start = Date.now();
			while (Date.now() - start < timeoutMs) {
				if (ui.lastSession !== undefined) return ui.lastSession;
				await new Promise((resolve) => setTimeout(resolve, 5));
			}
			return ui.lastSession;
		},
		cleanup: () => {
			if (ownsAgentDir) rmSync(agentDir, { recursive: true, force: true });
		},
	};
}

/** Synthetic secret marker used by the journey; never committed to evidence. */
export function slice3Secret(purpose: string): string {
	return `sk-slice3-${purpose}-${randomUUID().replaceAll("-", "").slice(0, 16)}`;
}

export function isFullUuid(value: string): boolean {
	return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}
