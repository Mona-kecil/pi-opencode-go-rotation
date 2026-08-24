// Shared extension harness for secure-pool feature tests.
//
// Replicates real Pi behavior the acceptance journey needs beyond the pure
// helpers: the extension exposes the /opencode command and provider hooks, and
// Pi supports multiple handlers per event in registration order, so FakePiHost
// keeps an ordered array per event. The runtime credential recorder stores
// account identity and application ordering only -- never the secret.
//
// Integration-owner maintained after Slice 1 lands; feature tests build on it.

import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AccountId, MetadataRepository, PersistentCredentialReader, SecretBackend } from "../../src/contracts.ts";
import { createOpencodeGoRotationExtension, type ExtensionOptions, type FetchApi } from "../../src/index.ts";
import { FileAuthJsonReader } from "../../src/storage/auth-json.ts";
import { getMetadataPath, readMetadataFile, type PoolMetadata } from "../../src/storage/metadata.ts";
import { FileMetadataRepository } from "../../src/storage/repository.ts";
import { FakeClock, FakeTimers } from "./fake-clock.ts";
import { FakeSecretBackend } from "./fake-secret-backend.ts";

type EventHandler = (event: unknown, ctx: ExtensionContext) => unknown | Promise<unknown>;
type CommandHandler = (args: string, ctx: ExtensionContext) => unknown | Promise<unknown>;

export class FakePiHost {
	readonly handlers = new Map<string, EventHandler[]>();
	readonly commands = new Map<string, { description: string; handler: CommandHandler }>();

	on(event: string, handler: EventHandler): void {
		const list = this.handlers.get(event) ?? [];
		list.push(handler);
		this.handlers.set(event, list);
	}

	registerCommand(name: string, command: { description: string; handler: CommandHandler }): void {
		this.commands.set(name, command);
	}

	async emit(event: string, payload: unknown, ctx: ExtensionContext): Promise<unknown[]> {
		const handlers = this.handlers.get(event) ?? [];
		const results: unknown[] = [];
		for (const handler of handlers) {
			results.push(await handler(payload, ctx));
		}
		return results;
	}

	async runCommand(name: string, args: string, ctx: ExtensionContext): Promise<unknown> {
		const command = this.commands.get(name);
		if (!command) throw new Error(`missing command ${name}`);
		return await command.handler(args, ctx);
	}
}

export interface RuntimeRecord {
	provider: string;
	action: "set" | "remove";
	order: number;
}

/**
 * Recorder exposing a runtime key store the applier feature-detects. Records
 * provider and ordering only; the secret never enters a record.
 */
export class RuntimeRecorder {
	private order = 0;
	readonly records: RuntimeRecord[] = [];
	/** Synchronously throw on set. */
	throwSet: string | undefined;
	/** Async (promise-rejected) set failure. */
	asyncRejectSet: string | undefined;
	/** Synchronously throw on remove. */
	throwRemove: string | undefined;
	/** Remove attempts including throws (records only count successful calls). */
	removeAttempts = 0;

	readonly store: { setRuntimeApiKey(p: string, s: string): unknown; removeRuntimeApiKey(p: string): unknown } = {
		setRuntimeApiKey: (provider: string) => {
			if (this.throwSet !== undefined) throw new Error(this.throwSet);
			this.records.push({ provider, action: "set", order: ++this.order });
			if (this.asyncRejectSet !== undefined) {
				// A genuine then-able rejection: proves the extension awaits the
				// application (an unawaited promise would surface as an unhandled
				// rejection).
				return Promise.reject(new Error(this.asyncRejectSet));
			}
			return undefined;
		},
		removeRuntimeApiKey: (provider: string) => {
			this.removeAttempts++;
			if (this.throwRemove !== undefined) throw new Error(this.throwRemove);
			this.records.push({ provider, action: "remove", order: ++this.order });
			return undefined;
		},
	};

	providersApplied(): string[] {
		return this.records.filter((record) => record.action === "set").map((record) => record.provider);
	}

	get setCount(): number {
		return this.records.filter((record) => record.action === "set").length;
	}

	get removeCount(): number {
		return this.records.filter((record) => record.action === "remove").length;
	}
}

export interface HarnessState {
	notifications: string[];
	aborts: number;
}

export interface SecureHarnessOptions {
	/** Synthetic persistent credential; when provided, writes auth.json. */
	authJsonKey?: string;
	/** Raw auth.json content (JSON-serializable). */
	authJson?: unknown;
	/** Pre-seed a managed pool document. */
	initialPool?: Readonly<PoolMetadata>;
	/** Secrets to seed into the fake backend keyed by account id. */
	secrets?: Array<[string, string]>;
	fetch?: FetchApi;
	timers?: FakeTimers;
	clock?: FakeClock;
	backendOverride?: SecretBackend;
	credentialReader?: PersistentCredentialReader;
	/** Test/embedded repository override (e.g. one that fails a metadata update). */
	repository?: MetadataRepository;
	/** The extension-time registry stores only the recorder store under this path. */
	registryShape?: "runtime" | "authStorage";
	/** Reuse an existing agent directory (shared-store tests); cleanup is skipped. */
	agentDir?: string;
}

export interface SecureHarness {
	pi: FakePiHost;
	ctx: ExtensionContext;
	state: HarnessState;
	recorder: RuntimeRecorder;
	backend: FakeSecretBackend;
	timers: FakeTimers;
	clock: FakeClock;
	agentDir: string;
	metadataPath: string;
	/** Read the current on-disk metadata file. */
	readPool(): Readonly<PoolMetadata>;
	/** Overwrite the metadata file directly (seeding). */
	writePool(meta: Readonly<PoolMetadata>): void;
	cleanup(): void;
}

function defaultFetch(): FetchApi {
	return async () => ({ ok: false, status: 404, json: async () => ({}) });
}

export function createSecureHarness(options: SecureHarnessOptions = {}): SecureHarness {
	const agentDir = options.agentDir ?? mkdtempSync(join(tmpdir(), "opencode-secure-test-"));
	const ownsAgentDir = options.agentDir === undefined;
	mkdirSync(join(agentDir, "opencode-rotation"), { recursive: true, mode: 0o700 });
	const metadataPath = getMetadataPath(agentDir);

	if (options.authJsonKey !== undefined) {
		writeFileSync(
			join(agentDir, "auth.json"),
			JSON.stringify({ "opencode-go": { type: "api_key", key: options.authJsonKey } }),
			{ mode: 0o600 },
		);
	} else if (options.authJson !== null && options.authJson !== undefined) {
		writeFileSync(join(agentDir, "auth.json"), JSON.stringify(options.authJson), { mode: 0o600 });
	}

	if (options.initialPool !== undefined) {
		writeFileSync(metadataPath, `${JSON.stringify(options.initialPool, null, 2)}\n`, { mode: 0o600 });
	}

	const fakeBackend = new FakeSecretBackend();
	for (const [accountId, secret] of options.secrets ?? []) {
		fakeBackend.seed(accountId as AccountId, secret);
	}
	const backend: SecretBackend = options.backendOverride ?? fakeBackend;

	const timers = options.timers ?? new FakeTimers();
	const clock = options.clock ?? new FakeClock();
	const credentialReader: PersistentCredentialReader =
		options.credentialReader ?? new FileAuthJsonReader(join(agentDir, "auth.json"));
	const extensionOptions: ExtensionOptions = {
		timers,
		clock,
		fetch: options.fetch ?? defaultFetch(),
		repository: options.repository ?? new FileMetadataRepository(metadataPath),
		secretBackend: backend,
		credentialReader,
	};

	const pi = new FakePiHost();
	const state: HarnessState = { notifications: [], aborts: 0 };
	const recorder = new RuntimeRecorder();

	const registryBase: Record<string, unknown> = {};
	registryBase[options.registryShape ?? "runtime"] = recorder.store;
	const modelRegistry = {
		...registryBase,
	};

	const ctx = {
		model: { provider: "opencode-go", baseUrl: "https://example.test/opencode" },
		modelRegistry,
		ui: {
			notify: (message: string) => {
				state.notifications.push(message);
			},
		},
		abort: () => {
			state.aborts++;
		},
	} as unknown as ExtensionContext;

	createOpencodeGoRotationExtension(extensionOptions)(pi as unknown as ExtensionAPI);

	const poolPath = metadataPath;

	return {
		pi,
		ctx,
		state,
		recorder,
		backend: fakeBackend,
		timers,
		clock,
		agentDir,
		metadataPath: poolPath,
		readPool: (): Readonly<PoolMetadata> => readMetadataFile(poolPath),
		writePool: (meta) => {
			writeFileSync(poolPath, `${JSON.stringify(meta, null, 2)}\n`, { mode: 0o600 });
		},
		cleanup: () => {
			if (ownsAgentDir) rmSync(agentDir, { recursive: true, force: true });
		},
	};
}

export type { ExtensionContext } from "@earendil-works/pi-coding-agent";
export type {
	MetadataRepository,
	PersistentCredentialReader,
	SecretBackend,
	PoolMetadata,
} from "../../src/contracts.ts";
