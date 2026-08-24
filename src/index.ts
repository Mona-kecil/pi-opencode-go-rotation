// Secure OpenCode Go rotation extension (Slice 1 integration wiring).
//
// Slice 1 outcome: on macOS an empty managed pool adopts only Pi's persistent
// `auth.json` opencode-go api_key once as account `default` (origin
// `auth-json`), stores the secret in the macOS Keychain
// (service `pi-opencode-go-rotation`, account = full-UUID id), writes
// schema-v2 metadata at `opencode-rotation/accounts.json`, and applies the
// active managed credential through Pi's runtime credential API (awaited,
// feature-detected, sanitized). An OPENCODE_API_KEY-only environment is never
// imported or overridden: the empty managed pool leaves Pi's normal auth
// untouched, and no managed pool is ever cleared, stripped, or overridden.
//
// Security model:
//   - No production path persists a plaintext API key. The legacy plaintext
//     store is detected and refused with explicit guidance, never migrated.
//   - Keychain writes pass the secret through child stdin; the secret never
//     appears in argv, metadata, logs, session state, status, or notifications.
//   - Secret-bearing `/opencode add <name> <key>` is refused everywhere until
//     Slice 3 ships masked input.
//   - Runtime credential application is scoped strictly to `opencode-go`.
//
// User-visible models/transports remain Pi-owned; this extension only registers
// the `/opencode` command and the constraining provider hooks.

import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { newAccountId, type AccountId, type AccountMeta } from "./contracts.ts";
import { FileMetadataRepository } from "./storage/repository.ts";
import { getMetadataPath, type PoolMetadata } from "./storage/metadata.ts";
import { createSecretBackend, validateSecret } from "./storage/secret-backend.ts";
import { FileAuthJsonReader } from "./storage/auth-json.ts";
import { detectLegacyPlaintextConfig, LEGACY_CONFIG_GUIDANCE } from "./storage/legacy-config.ts";
import { applyRuntimeCredential, clearRuntimeCredential, RUNTIME_PROVIDER } from "./runtime-applier.ts";
import { formatPoolStatus } from "./ui/reporter.ts";
import type {
	MetadataRepository,
	PersistentCredentialReader,
	RuntimeApplyResult,
	SecretBackend,
} from "./contracts.ts";

// --- Upstream constants, classification, and usage parsing ------------------

const PROVIDER = "opencode-go";
const OPENCODE_GO_USAGE_URL = "https://opencode.ai/zen/go/v1/usage";
const OPENCODE_GO_USAGE_TIMEOUT_MS = 10_000;
const DEFAULT_QUOTA_BLOCK_FALLBACK_MS = 60 * 60_000;

const FIXED_WINDOW_QUOTA_RE = /\b(?:5[- ]hour|weekly|monthly)\b[\s\S]*\b(?:usage\s+)?(?:quota|limit)\b|\b(?:usage|plan)\s+allocated\s+quota\s+exceeded\b|\b(?:quota|limit)\b[\s\S]*\b(?:will\s+reset|resets?\s+at|fixed[- ]window)\b/i;
const TRANSIENT_RATE_LIMIT_RE = /\b429\b|rate.?limit|too many requests|quota|usage limit|limit reached/i;

export function shouldWatchProvider(provider: string | undefined): boolean {
	return provider === PROVIDER;
}

export type RateLimitKind = "transient" | "fixed-window-quota";

export function classifyRateLimitError(message: string): RateLimitKind | undefined {
	if (FIXED_WINDOW_QUOTA_RE.test(message)) return "fixed-window-quota";
	if (TRANSIENT_RATE_LIMIT_RE.test(message)) return "transient";
	return undefined;
}

export interface TimerApi {
	setTimeout(callback: () => void, ms: number): unknown;
	clearTimeout(timer: unknown): void;
}

export type ProviderActivityPhase = "waiting-for-response" | "waiting-for-stream" | "streaming";

export interface ProviderTimeoutInfo {
	phase: ProviderActivityPhase;
	idleMs: number;
	elapsedMs: number;
	idleForMs: number;
	lastStatus?: number;
}

export function shouldRotateAfterWatchdogTimeout(timeoutInfo: ProviderTimeoutInfo, rateLimitAlreadyRotated: boolean): boolean {
	return timeoutInfo.lastStatus !== 429 || !rateLimitAlreadyRotated;
}

export interface ClockApi {
	now(): number;
}

export interface FetchResponseApi {
	ok: boolean;
	status: number;
	json(): Promise<unknown>;
}

export type FetchApi = (url: string, init: { method: "GET"; headers: Record<string, string>; signal?: AbortSignal }) => Promise<FetchResponseApi>;

export interface ExtensionOptions {
	timers?: TimerApi;
	clock?: ClockApi;
	fetch?: FetchApi;
	/** Test/embedded override; defaults to the platform backend (macOS Keychain). */
	secretBackend?: SecretBackend | null;
	/** Test/embedded override; defaults to the on-disk repository under PI_CODING_AGENT_DIR. */
	repository?: MetadataRepository;
	/** Test/embedded override; defaults to reading Pi's persistent auth.json. */
	credentialReader?: PersistentCredentialReader;
}

export type OpenCodeGoUsageWindowStatus = "active" | "rate-limited" | "unknown";

export interface OpenCodeGoUsageWindow {
	name?: string;
	status: OpenCodeGoUsageWindowStatus;
	usagePercent?: number;
	resetInSec?: number;
	used?: number;
	limit?: number;
	remaining?: number;
	resetAt?: string;
	startAt?: string;
	endAt?: string;
}

export interface OpenCodeGoUsageResponse {
	windows: OpenCodeGoUsageWindow[];
}

type UsageFetchResult = {
	ok: true;
	keyName: string;
	usage: OpenCodeGoUsageResponse;
} | {
	ok: false;
	keyName?: string;
	message: string;
};

interface UsageLookupTarget {
	readonly accountId: AccountId;
	readonly keyName: string;
	readonly bearerToken: string;
}

interface RequestState {
	readonly epoch: number;
	readonly accountId: AccountId;
	readonly keyName: string;
	responseHandled: boolean;
}

export class ProviderIdleWatchdog {
	private timer: unknown | undefined;
	private active = false;
	private timedOut = false;
	private phase: ProviderActivityPhase = "waiting-for-response";
	private startedAt = 0;
	private lastActivityAt = 0;
	private lastStatus: number | undefined;
	private timeoutInfo: ProviderTimeoutInfo | undefined;
	private readonly options: {
		idleMs: number;
		onTimeout: () => void;
		timers?: TimerApi;
		clock?: ClockApi;
	};

	constructor(options: {
		idleMs: number;
		onTimeout: () => void;
		timers?: TimerApi;
		clock?: ClockApi;
	}) {
		this.options = options;
	}

	start(): void {
		const now = this.now();
		this.active = true;
		this.timedOut = false;
		this.timeoutInfo = undefined;
		this.phase = "waiting-for-response";
		this.startedAt = now;
		this.lastActivityAt = now;
		this.lastStatus = undefined;
		this.schedule();
	}

	response(status: number): void {
		if (!this.active || this.timedOut) return;
		this.phase = "waiting-for-stream";
		this.lastStatus = status;
		this.markActivity();
	}

	streamActivity(): void {
		if (!this.active || this.timedOut) return;
		this.phase = "streaming";
		this.markActivity();
	}

	activity(): void {
		if (!this.active || this.timedOut) return;
		this.markActivity();
	}

	stop(): void {
		this.active = false;
		this.clear();
	}

	consumeTimeoutInfo(): ProviderTimeoutInfo | undefined {
		const result = this.timeoutInfo;
		this.timeoutInfo = undefined;
		this.timedOut = false;
		return result;
	}

	currentTimeoutInfo(): ProviderTimeoutInfo | undefined {
		return this.timeoutInfo;
	}

	private markActivity(): void {
		this.lastActivityAt = this.now();
		this.schedule();
	}

	private now(): number {
		return this.options.clock?.now() ?? Date.now();
	}

	private getTimers(): TimerApi {
		return this.options.timers ?? {
			setTimeout: (callback, ms) => globalThis.setTimeout(callback, ms),
			clearTimeout: (timer) => globalThis.clearTimeout(timer as Parameters<typeof globalThis.clearTimeout>[0]),
		};
	}

	private schedule(): void {
		this.clear();
		const timers = this.getTimers();
		this.timer = timers.setTimeout(() => {
			if (!this.active || this.timedOut) return;
			const now = this.now();
			this.timeoutInfo = {
				phase: this.phase,
				idleMs: this.options.idleMs,
				elapsedMs: Math.max(0, now - this.startedAt),
				idleForMs: Math.max(0, now - this.lastActivityAt),
				lastStatus: this.lastStatus,
			};
			this.timedOut = true;
			this.active = false;
			this.timer = undefined;
			this.options.onTimeout();
		}, this.options.idleMs);
	}

	private clear(): void {
		if (this.timer === undefined) return;
		const timers = this.getTimers();
		timers.clearTimeout(this.timer);
		this.timer = undefined;
	}
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readString(record: Record<string, unknown>, keys: string[]): string | undefined {
	for (const key of keys) {
		const value = record[key];
		if (typeof value === "string") return value;
	}
	return undefined;
}

function readNumber(record: Record<string, unknown>, keys: string[]): number | undefined {
	for (const key of keys) {
		const value = record[key];
		if (typeof value === "number" && Number.isFinite(value)) return value;
	}
	return undefined;
}

function parseOpenCodeGoUsageWindow(value: unknown): OpenCodeGoUsageWindow | undefined {
	if (!isRecord(value)) return undefined;
	const status: OpenCodeGoUsageWindowStatus = value.status === "ok" || value.status === "active"
		? "active"
		: value.status === "rate-limited" ? "rate-limited" : "unknown";
	const name = readString(value, ["name", "window", "period", "label"]);
	const usagePercent = readNumber(value, ["usagePercent", "usage_percent", "percent"]);
	const resetInSec = readNumber(value, ["resetInSec", "reset_in_sec", "resetSeconds", "reset_seconds"]);
	const used = readNumber(value, ["used", "usage", "usedTokens"]);
	const limit = readNumber(value, ["limit", "quota", "total"]);
	const remaining = readNumber(value, ["remaining", "remainingTokens"]);
	const resetAt = readString(value, ["resetAt", "reset_at", "resetsAt", "resets_at"]);
	const startAt = readString(value, ["startAt", "start_at", "startsAt", "starts_at"]);
	const endAt = readString(value, ["endAt", "end_at", "endsAt", "ends_at"]);
	return {
		status,
		...(name === undefined ? {} : { name }),
		...(usagePercent === undefined ? {} : { usagePercent }),
		...(resetInSec === undefined ? {} : { resetInSec }),
		...(used === undefined ? {} : { used }),
		...(limit === undefined ? {} : { limit }),
		...(remaining === undefined ? {} : { remaining }),
		...(resetAt === undefined ? {} : { resetAt }),
		...(startAt === undefined ? {} : { startAt }),
		...(endAt === undefined ? {} : { endAt }),
	};
}

export function parseOpenCodeGoUsage(value: unknown): OpenCodeGoUsageResponse | undefined {
	if (!isRecord(value)) return undefined;
	const windows: OpenCodeGoUsageWindow[] = [];
	if (Array.isArray(value.windows)) {
		for (const window of value.windows) {
			const parsed = parseOpenCodeGoUsageWindow(window);
			if (!parsed) return undefined;
			windows.push(parsed);
		}
		return { windows };
	}
	if (!isRecord(value.usage)) return undefined;
	for (const [name, window] of Object.entries(value.usage)) {
		const parsed = parseOpenCodeGoUsageWindow(window);
		if (!parsed) return undefined;
		windows.push(parsed.name === undefined ? { ...parsed, name } : parsed);
	}
	return { windows };
}

async function fetchOpenCodeGoUsage(target: UsageLookupTarget | undefined, fetchApi: FetchApi, timers?: TimerApi): Promise<UsageFetchResult> {
	if (!target) return { ok: false, message: "No managed OpenCode Go accounts configured." };
	const controller = new AbortController();
	const timeoutFailure: UsageFetchResult = { ok: false, keyName: target.keyName, message: "Usage request timed out after 10s." };
	const timerApi = timers ?? {
		setTimeout: (callback, ms) => globalThis.setTimeout(callback, ms),
		clearTimeout: (timer) => globalThis.clearTimeout(timer as Parameters<typeof globalThis.clearTimeout>[0]),
	};
	let didTimeout = false;
	let timeout: unknown;
	const request = (async (): Promise<UsageFetchResult> => {
		try {
			const response = await fetchApi(OPENCODE_GO_USAGE_URL, {
				method: "GET",
				headers: {
					Accept: "application/json",
					Authorization: `Bearer ${target.bearerToken}`,
				},
				signal: controller.signal,
			});
			if (!response.ok) {
				return { ok: false, keyName: target.keyName, message: `Usage request failed with HTTP ${response.status}.` };
			}
			const usage = parseOpenCodeGoUsage(await response.json());
			if (!usage) return { ok: false, keyName: target.keyName, message: "Usage response did not match the expected OpenCode Go shape." };
			return { ok: true, keyName: target.keyName, usage };
		} catch {
			if (didTimeout) return timeoutFailure;
			return { ok: false, keyName: target.keyName, message: "Usage request failed." };
		}
	})();
	const timedOut = new Promise<UsageFetchResult>((resolve) => {
		timeout = timerApi.setTimeout(() => {
			didTimeout = true;
			controller.abort();
			resolve(timeoutFailure);
		}, OPENCODE_GO_USAGE_TIMEOUT_MS);
	});
	try {
		return await Promise.race([request, timedOut]);
	} finally {
		timerApi.clearTimeout(timeout);
	}
}

function hasRateLimitedUsageWindow(result: UsageFetchResult): boolean {
	return result.ok && result.usage.windows.some((window) => window.status === "rate-limited");
}

function getRateLimitedUntil(usage: OpenCodeGoUsageResponse, now: number, fallbackMs: number): number {
	let blockedUntil = now;
	for (const window of usage.windows) {
		if (window.status !== "rate-limited") continue;
		const resetTimes: number[] = [];
		if (window.resetInSec !== undefined) {
			const reset = now + window.resetInSec * 1000;
			if (Number.isFinite(reset) && reset > now) resetTimes.push(reset);
		}
		for (const timestamp of [window.resetAt, window.endAt]) {
			if (!timestamp) continue;
			const parsed = Date.parse(timestamp);
			if (Number.isFinite(parsed) && parsed > now) resetTimes.push(parsed);
		}
		blockedUntil = Math.max(
			blockedUntil,
			resetTimes.length > 0 ? Math.max(...resetTimes) : now + fallbackMs,
		);
	}
	return blockedUntil > now ? blockedUntil : now + fallbackMs;
}

function parseFixedWindowQuotaReset(message: string, now: number): number | undefined {
	const resetText = message.match(/\b(?:will\s+)?resets?(?:\s+at|\s+on)?\s+([^.;\n]+)/i)?.[1];
	if (resetText) {
		const parsed = Date.parse(resetText.trim());
		if (Number.isFinite(parsed) && parsed > now) return parsed;
	}
	return undefined;
}

function getEarliestQuotaReset(metadata: Readonly<PoolMetadata>, now: number): number | undefined {
	let earliest: number | undefined;
	for (const until of Object.values(metadata.quotaBlockedUntil)) {
		if (typeof until === "number" && Number.isFinite(until) && until > now) {
			earliest = earliest === undefined ? until : Math.min(earliest, until);
		}
	}
	return earliest;
}

function isQuotaBlocked(metadata: Readonly<PoolMetadata>, accountId: AccountId, now: number): boolean {
	const until = metadata.quotaBlockedUntil[accountId];
	return typeof until === "number" && Number.isFinite(until) && until > now;
}

/** Shared cursor: prefer the active account; otherwise the first eligible (unblocked) account. */
function selectEligibleAccount(metadata: Readonly<PoolMetadata>, now: number): AccountMeta | undefined {
	if (metadata.accounts.length === 0) return undefined;
	const active = metadata.accounts.find((account) => account.id === metadata.activeAccountId) ?? metadata.accounts[0];
	if (!isQuotaBlocked(metadata, active.id, now)) return active;
	return metadata.accounts.find((account) => !isQuotaBlocked(metadata, account.id, now));
}

function formatUsageAmount(value: number | undefined): string | undefined {
	return value === undefined ? undefined : value.toLocaleString("en-US");
}

export function formatResetIn(seconds: number): string {
	if (seconds <= 0) return "now";
	const days = Math.floor(seconds / 86_400);
	const hours = Math.floor((seconds % 86_400) / 3_600);
	const minutes = Math.ceil((seconds % 3_600) / 60);
	if (days > 0) return hours > 0 ? `${days}d ${hours}h` : `${days}d`;
	if (hours > 0) return minutes > 0 ? `${hours}h ${minutes}m` : `${hours}h`;
	return minutes > 0 ? `${minutes}m` : "less than 1m";
}

function formatUsageWindow(window: OpenCodeGoUsageWindow, index: number): string {
	const label = window.name ?? `window ${index + 1}`;
	const details = [`${label}: ${window.status}`];
	const used = formatUsageAmount(window.used);
	const limit = formatUsageAmount(window.limit);
	const remaining = formatUsageAmount(window.remaining);
	if (window.usagePercent !== undefined) details.push(`${Math.round(window.usagePercent)}% used`);
	if (used !== undefined && limit !== undefined) details.push(`${used}/${limit} used`);
	else if (used !== undefined) details.push(`${used} used`);
	if (remaining !== undefined) details.push(`${remaining} remaining`);
	if (window.resetInSec !== undefined) details.push(`resets in ${formatResetIn(window.resetInSec)}`);
	else if (window.resetAt) details.push(`resets ${window.resetAt}`);
	else if (window.endAt) details.push(`ends ${window.endAt}`);
	return details.join("; ");
}

export function formatUsageStatus(result: UsageFetchResult): string {
	if (!result.ok) {
		return `OpenCode usage unavailable${result.keyName ? ` for ${result.keyName}` : ""}: ${result.message}`;
	}
	if (result.usage.windows.length === 0) return `OpenCode usage for ${result.keyName}: no usage windows returned.`;
	return [`OpenCode usage for ${result.keyName}:`, ...result.usage.windows.map(formatUsageWindow)].join("\n");
}

interface WatchdogEvent {
	time: number;
	keyName?: string;
	rotatedTo?: string;
	activeKey?: string;
	phase: ProviderActivityPhase;
	idleMs: number;
	elapsedMs: number;
	idleForMs: number;
	lastStatus?: number;
}

function formatDuration(ms: number): string {
	const seconds = Math.max(0, Math.ceil(ms / 1000));
	if (seconds < 60) return `${seconds}s`;
	const minutes = Math.floor(seconds / 60);
	const remainder = seconds % 60;
	return remainder ? `${minutes}m ${remainder}s` : `${minutes}m`;
}

function formatTimeoutInfo(info: ProviderTimeoutInfo): string {
	const status = info.lastStatus === undefined ? "" : `, last HTTP ${info.lastStatus}`;
	return `${info.phase.replaceAll("-", " ")} stalled after ${formatDuration(info.elapsedMs)} (${formatDuration(info.idleForMs)} idle${status})`;
}

function formatWatchdogEvents(events: WatchdogEvent[], now = Date.now()): string {
	if (events.length === 0) return "No OpenCode Go watchdog timeouts recorded this session.";
	return events
		.slice()
		.reverse()
		.map((event, index) => {
			const age = formatDuration(now - event.time);
			const key = event.keyName ? ` key=${event.keyName}` : "";
			const rotation = event.rotatedTo ? ` rotated=${event.rotatedTo}` : event.activeKey ? ` using=${event.activeKey}` : " rotated=none";
			const status = event.lastStatus === undefined ? "" : ` status=${event.lastStatus}`;
			return `${index + 1}. ${age} ago ${event.phase.replaceAll("-", " ")}${status}${key}${rotation} elapsed=${formatDuration(event.elapsedMs)} idle=${formatDuration(event.idleForMs)}`;
		})
		.join("\n");
}

// --- Extension --------------------------------------------------------------

const HELP_TEXT = [
	"Usage: /opencode [status|events|usage|use <n> [--force]|next [--force]|add <name>|rm <n>|reset|watchdog [status|on|off|<seconds>]]",
	"add/capture/rename/import/export arrive in later slices; secret input is masked there.",
].join("\n");

const ADD_REFUSAL = "Refused: /opencode add stores an API key and is not available yet. " +
	"Enter keys through the masked TUI flow (coming in a later slice). Nothing was stored.";

export function createOpencodeGoRotationExtension(options: ExtensionOptions = {}) {
	return function opencodeGoRotationExtension(pi: ExtensionAPI) {
		let stack: {
			repository: MetadataRepository;
			backend: SecretBackend | null;
			reader: PersistentCredentialReader;
		} | undefined;

		let requestEpoch = 0;
		let requestState: RequestState | undefined;
		let lastPoolAccounts: readonly AccountMeta[] = [];
		let legacyGuidanceShown = false;

		let watchdog: ProviderIdleWatchdog | undefined;
		let watchdogAbortPending = false;
		let watchdogAbortMessage: string | undefined;
		let watchdogTimeoutInfo: ProviderTimeoutInfo | undefined;
		let watchdogRequestTimedOut = false;
		const watchdogEvents: WatchdogEvent[] = [];

		const now = (): number => options.clock?.now() ?? Date.now();
		const fetchApi: FetchApi = options.fetch ?? globalThis.fetch.bind(globalThis);

		/** In-memory dedup: the (account, metadata revision) already applied per registry. */
		const appliedRuntime = new WeakMap<object, { accountId: AccountId; revision: number }>();

		function getStack() {
			if (stack) return stack;
			stack = {
				repository: options.repository ?? new FileMetadataRepository(getMetadataPath()),
				backend: options.secretBackend === undefined ? createSecretBackend() : options.secretBackend,
				reader: options.credentialReader ?? new FileAuthJsonReader(),
			};
			return stack;
		}

		/** Notification-safe text: strip home prefixes and collapse whitespace. */
		function sanitizeForNotification(text: string): string {
			return text.replace(/\/Users\/[^/]+/g, "~").replace(/\s+/g, " ").trim();
		}

		function invalidateAutomaticDecisions(): void {
			requestEpoch++;
		}

		let lastBackendWarning: { message: string; at: number } | undefined;

		/** One warning per distinct backend condition per minute, per process. */
		function notifyBackendWarning(ctx: { ui: { notify(m: string, l: "info" | "warning" | "error"): void } }, message: string): void {
			const current = now();
			if (lastBackendWarning && lastBackendWarning.message === message && current - lastBackendWarning.at < 60_000) {
				return;
			}
			lastBackendWarning = { message, at: current };
			ctx.ui.notify(`OpenCode: ${message}.`, "warning");
		}

		function isCurrentRequestState(state: RequestState): boolean {
			return requestState !== undefined
				&& requestState.epoch === state.epoch
				&& requestState.accountId === state.accountId
				&& requestState.epoch === requestEpoch;
		}

		function getCurrentRequestState(): RequestState | undefined {
			if (!requestState) return undefined;
			return requestState.epoch === requestEpoch ? requestState : undefined;
		}

		function markResponseHandled(state: RequestState): void {
			if (requestState && requestState.epoch === state.epoch && requestState.accountId === state.accountId) {
				requestState = { ...requestState, responseHandled: true };
			}
		}

		function stopWatchdog(): ProviderTimeoutInfo | undefined {
			const timeoutInfo = watchdog?.consumeTimeoutInfo();
			watchdog?.stop();
			watchdog = undefined;
			return timeoutInfo;
		}

		function resetWatchdogAbortState(): void {
			watchdogAbortPending = false;
			watchdogAbortMessage = undefined;
			watchdogTimeoutInfo = undefined;
		}

		function clearWatchdogTimeoutGuard(): void {
			watchdogRequestTimedOut = false;
		}

		function recordWatchdogEvent(event: WatchdogEvent): void {
			watchdogEvents.push(event);
			while (watchdogEvents.length > 10) watchdogEvents.shift();
		}

		async function startWatchdog(ctx: Pick<ExtensionContext, "modelRegistry" | "ui" | "abort">): Promise<void> {
			stopWatchdog();
			resetWatchdogAbortState();
			clearWatchdogTimeoutGuard();
			const metadata = await getStack().repository.read();
			if (!metadata.watchdog.enabled) return;
			const idleMs = metadata.watchdog.initialResponseMs;
			watchdog = new ProviderIdleWatchdog({
				idleMs,
				onTimeout: () => {
					const rateLimitAlreadyHandled = getCurrentRequestState()?.responseHandled ?? false;
					invalidateAutomaticDecisions();
					watchdogRequestTimedOut = true;
					const timeoutInfo = watchdog?.currentTimeoutInfo() ?? {
						phase: "waiting-for-response",
						idleMs,
						elapsedMs: idleMs,
						idleForMs: idleMs,
					};
					const previousKey = lastPoolAccounts.find((account) => account.id === requestState?.accountId)?.name;
					const canRotate = lastPoolAccounts.length > 1 && shouldRotateAfterWatchdogTimeout(timeoutInfo, rateLimitAlreadyHandled);
					watchdogTimeoutInfo = timeoutInfo;
					recordWatchdogEvent({
						time: now(),
						keyName: previousKey,
						activeKey: previousKey,
						...timeoutInfo,
					});
					watchdogAbortPending = true;
					watchdogAbortMessage = canRotate
						? `OpenCode Go timeout: ${formatTimeoutInfo(timeoutInfo)}; rotating to another managed account; retrying.`
						: `OpenCode Go timeout: ${formatTimeoutInfo(timeoutInfo)}; no other managed account available; retrying.`;
					ctx.ui.notify(watchdogAbortMessage, canRotate ? "info" : "warning");
					ctx.abort();
				},
				timers: options.timers,
				clock: options.clock,
			});
			watchdog.start();
		}

		async function readActiveSecret(stack0: {
			backend: SecretBackend | null;
		}, account: AccountMeta): Promise<{ status: "ok"; secret: string } | { status: "missing" } | { status: "unreadable"; code: string; message: string }> {
			if (!stack0.backend) return { status: "unreadable", code: "unsupported-platform", message: "Managed secret storage is not supported on this platform" };
			try {
				return await stack0.backend.read(account.id);
			} catch (error) {
				return {
					status: "unreadable",
					code: "io-error",
					message: sanitizeForNotification(error instanceof Error ? error.message : "Managed secret read failed"),
				};
			}
		}

		/**
		 * Apply the currently selected managed credential through the runtime
		 * applier. Empty/blocked/missing-secret pools apply nothing (do-no-harm:
		 * Pi's own credential chain is never cleared, stripped, or overridden).
		 */
		async function applyManagedCredential(ctx: { modelRegistry: object; ui: { notify(m: string, l: "info" | "warning" | "error"): void } }): Promise<{
			status: "applied" | "none" | "unsupported" | "failed";
			account?: AccountMeta;
			reason?: "empty-pool" | "all-unavailable" | "no-readable-secret";
			earliestRecoveryAt?: number;
		}> {
			const stack0 = getStack();
			const metadata = await stack0.repository.read();
			lastPoolAccounts = metadata.accounts;

			const account = selectEligibleAccount(metadata, now());
			if (!account) {
				if (metadata.accounts.length === 0) {
					// Empty pool. Do-no-harm: Pi's normal credential chain is cleared
					// only when this extension can prove -- via the in-memory WeakMap --
					// that it previously applied a managed override to this exact
					// registry. A genuinely unmanaged empty pool never calls clear.
					// On clear failure/unsupported the WeakMap entry is kept so the
					// stale override is retried on a later request and safely reported.
					if (appliedRuntime.has(ctx.modelRegistry)) {
						const cleared = await clearRuntimeCredential(ctx.modelRegistry, RUNTIME_PROVIDER);
						if (cleared.status === "applied") {
							appliedRuntime.delete(ctx.modelRegistry);
						} else {
							ctx.ui.notify(`OpenCode: the managed account pool is empty but the previously applied managed override could not be cleared (${cleared.message}). It will be retried on the next request. Pi's normal credential chain is untouched for now.`, "warning");
						}
					}
					return { status: "none", reason: "empty-pool" };
				}
				return {
					status: "none",
					reason: "all-unavailable",
					earliestRecoveryAt: getEarliestQuotaReset(metadata, now()),
				};
			}

			// Dedup on (selected account, metadata revision): any metadata
			// transaction -- a cross-process import, an account/health/config
			// change, a secret replacement -- bumps the revision, so a stale
			// applied-key entry can never mask a newer secret. Re-applying the
			// same secret after an unrelated metadata change is idempotent.
			const applied = appliedRuntime.get(ctx.modelRegistry);
			if (applied && applied.accountId === account.id && applied.revision === metadata.revision) {
				return { status: "applied", account };
			}

			const readResult = await readActiveSecret(stack0, account);
			if (readResult.status === "missing") {
				return { status: "none", reason: "no-readable-secret" };
			}
			if (readResult.status === "unreadable") {
				notifyBackendWarning(ctx, `${account.name} secret is unavailable (${readResult.message})`);
				return { status: "none", reason: "no-readable-secret" };
			}

			const result = await applyRuntimeCredential(ctx.modelRegistry, RUNTIME_PROVIDER, readResult.secret);
			if (result.status === "applied") {
				appliedRuntime.set(ctx.modelRegistry, { accountId: account.id, revision: metadata.revision });
				return { status: "applied", account };
			}
			if (result.status === "unsupported") {
				ctx.ui.notify(`OpenCode: ${result.message}. Pi's normal credential chain remains untouched.`, "warning");
				return { status: "unsupported", account };
			}
			ctx.ui.notify(`OpenCode: failed to apply the managed credential (${result.message}). Pi's normal credential chain remains.`, "error");
			return { status: "failed", account };
		}

		async function adoptPersistentCredential(ctx: Pick<ExtensionContext, "modelRegistry" | "ui">): Promise<boolean> {
			const stack0 = getStack();
			if (!stack0.backend) return false;
			const credential = await stack0.reader.readOpenCodeGo();
			if (credential.status !== "api-key") {
				if (credential.status === "unreadable") {
					ctx.ui.notify(`OpenCode: ${credential.message}. No managed account was created.`, "warning");
				}
				return false;
			}

			const accountId = newAccountId();
			try {
				validateSecret(credential.secret);
				await stack0.backend.write(accountId, credential.secret);
			} catch (error) {
				ctx.ui.notify(`OpenCode: failed to store the persistent credential in the Keychain (${sanitizeForNotification(error instanceof Error ? error.message : "write failed")}). No managed account was created; Pi keeps using its own credential chain.`, "error");
				return false;
			}

			let adopted = false;
			let metadataError: string | undefined;
			try {
				const { result } = await stack0.repository.update((draft) => {
					if (draft.accounts.length > 0) return false; // another process adopted first
					draft.accounts.push({
						id: accountId,
						name: "default",
						createdAt: now(),
						origin: "auth-json",
						secretState: "present",
					});
					draft.activeAccountId = accountId;
					return true;
				});
				adopted = result === true;
			} catch (error) {
				metadataError = sanitizeForNotification(error instanceof Error ? error.message : "write failed");
				adopted = false;
			}

			if (!adopted) {
				// Metadata did not take (concurrent adoption or failure): roll back
				// the Keychain write so no orphan secret is left behind, exactly
				// once, and report the true outcome of that rollback (it can fail).
				let rolledBack = false;
				try {
					await stack0.backend.delete(accountId);
					rolledBack = true;
				} catch {
					// The orphan remains; reported below instead of claiming a rollback.
				}
				if (metadataError !== undefined) {
					const rollbackText = rolledBack
						? "The managed copy was removed from the Keychain."
						: "The managed copy could not be removed from the Keychain; delete it manually in Keychain Access.";
					ctx.ui.notify(`OpenCode: failed to persist pool metadata (${metadataError}). ${rollbackText} No managed account was created; Pi keeps using its own credential chain.`, "error");
				}
				return false;
			}

			const applyResult = await applyRuntimeCredential(ctx.modelRegistry, RUNTIME_PROVIDER, credential.secret);
			if (applyResult.status === "applied") {
				const refreshed = await stack0.repository.read();
				appliedRuntime.set(ctx.modelRegistry, {
					accountId,
					revision: refreshed.revision,
				});
			}
			ctx.ui.notify(`OpenCode: imported persistent OpenCode Go credential as \`default\`${applyResult.status !== "applied" ? ` (${applyResult.message})` : ""}.`, applyResult.status === "applied" ? "info" : "warning");
			return true;
		}

		async function refreshPoolAfterStartup(): Promise<void> {
			const stack0 = getStack();
			const metadata = await stack0.repository.read();
			lastPoolAccounts = metadata.accounts;
			if (metadata.accounts.length > 0 && metadata.activeAccountId === undefined) {
				await stack0.repository.update((draft) => {
					draft.activeAccountId = draft.accounts[0].id;
				});
			}
		}

		async function refreshMetadataPools(): Promise<void> {
			lastPoolAccounts = (await getStack().repository.read()).accounts;
		}

		async function blockAccount(accountId: AccountId, blockedUntil: number, authoritative: boolean): Promise<void> {
			await getStack().repository.update((draft) => {
				if (!draft.accounts.some((account) => account.id === accountId)) return;
				const existing = draft.quotaBlockedUntil[accountId];
				draft.quotaBlockedUntil[accountId] = authoritative
					? blockedUntil
					: Math.max(typeof existing === "number" ? existing : 0, blockedUntil);
			});
		}

		async function getActiveUsageTarget(): Promise<UsageLookupTarget | undefined> {
			const stack0 = getStack();
			if (!stack0.backend) return undefined;
			const metadata = await stack0.repository.read();
			const account = metadata.accounts.find((entry) => entry.id === metadata.activeAccountId) ?? metadata.accounts[0];
			if (!account) return undefined;
			const readResult = await readActiveSecret(stack0, account);
			if (readResult.status !== "ok") return undefined;
			return { accountId: account.id, keyName: account.name, bearerToken: readResult.secret };
		}

		async function useAccountNumber(ctx: Pick<ExtensionContext, "modelRegistry" | "ui">, index: number, force: boolean): Promise<void> {
			const stack0 = getStack();
			const metadata = await stack0.repository.read();
			if (metadata.accounts.length === 0) {
				ctx.ui.notify("No managed OpenCode Go accounts. Use /opencode status.", "warning");
				return;
			}
			if (index < 1 || index > metadata.accounts.length) {
				ctx.ui.notify(`Invalid account number. Use 1-${metadata.accounts.length}.`, "warning");
				return;
			}
			const account = metadata.accounts[index - 1];
			if (!force && isQuotaBlocked(metadata, account.id, now())) {
				ctx.ui.notify(`OpenCode: ${account.name} is quota-blocked. Use "use ${index} --force" to override.`, "warning");
				return;
			}
			invalidateAutomaticDecisions();
			await stack0.repository.update((draft) => {
				if (force) delete draft.quotaBlockedUntil[account.id];
				draft.activeAccountId = account.id;
			});
			await refreshMetadataPools();
			const applied = await applyManagedCredential(ctx);
			if (applied.status === "applied") {
				ctx.ui.notify(`OpenCode: active account \`${account.name}\`${force ? " (forced override)" : ""}.`, "warning");
			} else {
				ctx.ui.notify(`OpenCode: activated \`${account.name}\` but its secret could not be applied.`, "warning");
			}
		}

		async function nextAccount(ctx: Pick<ExtensionContext, "modelRegistry" | "ui">, force: boolean): Promise<void> {
			const stack0 = getStack();
			const metadata = await stack0.repository.read();
			if (metadata.accounts.length === 0) {
				ctx.ui.notify("No managed OpenCode Go accounts.", "warning");
				return;
			}
			if (metadata.accounts.length === 1) {
				ctx.ui.notify("Only one managed account; there is no next account.", "info");
				return;
			}
			invalidateAutomaticDecisions();
			const currentIndex = Math.max(0, metadata.accounts.findIndex((account) => account.id === metadata.activeAccountId));
			let next: AccountMeta | undefined;
			for (let offset = 1; offset < metadata.accounts.length; offset++) {
				const candidate = metadata.accounts[(currentIndex + offset) % metadata.accounts.length];
				if (force || !isQuotaBlocked(metadata, candidate.id, now())) {
					next = candidate;
					break;
				}
			}
			if (!next) {
				ctx.ui.notify("No other eligible managed account is available.", "warning");
				return;
			}
			await stack0.repository.update((draft) => {
				if (force) delete draft.quotaBlockedUntil[next!.id];
				draft.activeAccountId = next!.id;
			});
			await refreshMetadataPools();
			const applied = await applyManagedCredential(ctx);
			ctx.ui.notify(`OpenCode: switched to \`${next.name}\`${applied.status !== "applied" ? " (secret not applied)" : ""}.`, "info");
		}

		async function removeAccountNumber(ctx: Pick<ExtensionContext, "modelRegistry" | "ui">, index: number): Promise<void> {
			const stack0 = getStack();
			const metadata = await stack0.repository.read();
			if (metadata.accounts.length === 0) {
				ctx.ui.notify("No managed OpenCode Go accounts.", "warning");
				return;
			}
			if (index < 1 || index > metadata.accounts.length) {
				ctx.ui.notify(`Invalid account number. Use 1-${metadata.accounts.length}.`, "warning");
				return;
			}
			const account = metadata.accounts[index - 1];
			invalidateAutomaticDecisions();
			// Metadata first, then secret: a failed secret deletion leaves an
			// unreachable orphan (reported), never a selectable uncertain entry.
			let removedFromPool = false;
			try {
				const { metadata: updated } = await stack0.repository.update((draft) => {
					draft.accounts = draft.accounts.filter((entry) => entry.id !== account.id);
					if (draft.activeAccountId === account.id) {
						draft.activeAccountId = draft.accounts[0]?.id;
					}
				});
				removedFromPool = !updated.accounts.some((entry) => entry.id === account.id);
			} catch (error) {
				ctx.ui.notify(`OpenCode: failed to remove \`${account.name}\` from the pool (${sanitizeForNotification(error instanceof Error ? error.message : "metadata write failed")}).`, "error");
				return;
			}
			await refreshMetadataPools();
			const remaining = (await getStack().repository.read()).accounts;
			if (remaining.length === 0) {
				const cleared = await clearRuntimeCredential(ctx.modelRegistry, RUNTIME_PROVIDER);
				if (cleared.status === "applied") {
					appliedRuntime.delete(ctx.modelRegistry);
				} else {
					// Retain the WeakMap proof: the account is gone from the pool, but if the
					// clear failed or is unsupported the runtime may still hold this
					// extension's stale override. The next opencode-go request/reload
					// empty-pool path retries the clear (exactly like an externally
					// emptied pool) until it succeeds, when the proof is finally dropped.
					ctx.ui.notify(`OpenCode: the managed credential could not be cleared from the runtime (${cleared.message}). It will be retried on the next request.`, "warning");
				}
			} else if (remaining.length > 0 && remaining[0].id !== account.id) {
				await applyManagedCredential(ctx);
			}
			try {
				await stack0.backend?.delete(account.id);
			} catch (error) {
				ctx.ui.notify(`OpenCode: removed \`${account.name}\` from the pool but could not delete its local secret (${sanitizeForNotification(error instanceof Error ? error.message : "secret delete failed")}). The stored secret is now unreachable.`, "warning");
			}
			ctx.ui.notify(`OpenCode: removed \`${account.name}\`${removedFromPool ? "" : " (pool unchanged)"}.`, "info");
		}

		pi.on("session_start", async (event, ctx) => {
			// Deliberately NOT clearing `appliedRuntime` here: the WeakMap is the
			// only proof this extension set a runtime override on this exact
			// registry, and that knowledge must survive session_start/reload so a
			// stale override is still cleared if another process empties the pool.
			invalidateAutomaticDecisions();
			requestState = undefined;
			clearWatchdogTimeoutGuard();

			if (!legacyGuidanceShown && detectLegacyPlaintextConfig().detected) {
				legacyGuidanceShown = true;
				ctx.ui.notify(`OpenCode: ${LEGACY_CONFIG_GUIDANCE}`, "error");
				// Deliberately do not manage the pool while a legacy plaintext
				// store exists; Pi's own credential chain keeps working.
				return;
			}

			const stack0 = getStack();
			if (!stack0.backend) return; // Slice 2 brings Linux/WSL storage; nothing managed here.

			const metadataBefore = await stack0.repository.read();
			if (metadataBefore.accounts.length === 0) {
				await adoptPersistentCredential(ctx);
			}
			await refreshMetadataPools();
			const metadataAfter = await stack0.repository.read();
			if (metadataAfter.accounts.length > 0) {
				await applyManagedCredential(ctx);
			}
			await refreshPoolAfterStartup();
		});

		pi.on("before_provider_request", async (_event, ctx) => {
			if (!shouldWatchProvider(ctx.model?.provider)) {
				invalidateAutomaticDecisions();
				requestState = undefined;
				stopWatchdog();
				resetWatchdogAbortState();
				clearWatchdogTimeoutGuard();
				return;
			}
			invalidateAutomaticDecisions();
			const applied = await applyManagedCredential(ctx);
			let account = applied.account;
			if (!account) {
				const metadata = await getStack().repository.read();
				account = metadata.accounts.find((entry) => entry.id === metadata.activeAccountId) ?? metadata.accounts[0];
				lastPoolAccounts = metadata.accounts;
			}
			requestState = account
				? { epoch: requestEpoch, accountId: account.id, keyName: account.name, responseHandled: false }
				: undefined;
			await startWatchdog(ctx);
		});

		pi.on("message_update", (event) => {
			const message = event.message;
			if (message.role !== "assistant" || !shouldWatchProvider(message.provider)) return;
			watchdog?.streamActivity();
		});

		pi.on("message_end", async (event, ctx) => {
			const message = event.message;
			if (message.role !== "assistant" || message.provider !== PROVIDER) return;

			const timeoutInfo = stopWatchdog() ?? watchdogTimeoutInfo;
			if (timeoutInfo || watchdogAbortPending) {
				const errorMessage = watchdogAbortMessage ?? `OpenCode Go timeout: ${timeoutInfo ? formatTimeoutInfo(timeoutInfo) : "no provider activity"}; retrying.`;
				resetWatchdogAbortState();
				return {
					message: {
						...message,
						stopReason: "error",
						errorMessage,
					},
				};
			}

			if (message.stopReason !== "error") {
				invalidateAutomaticDecisions();
				return;
			}
			const rateLimitKind = classifyRateLimitError(message.errorMessage ?? "");
			if (!rateLimitKind) {
				invalidateAutomaticDecisions();
				return;
			}
			const state = getCurrentRequestState();
			if (!state) return;

			if (rateLimitKind === "fixed-window-quota") {
				const currentTime = now();
				const authoritativeReset = parseFixedWindowQuotaReset(message.errorMessage ?? "", currentTime);
				const blockedUntil = authoritativeReset ?? currentTime + DEFAULT_QUOTA_BLOCK_FALLBACK_MS;
				await blockAccount(state.accountId, blockedUntil, authoritativeReset !== undefined);
				invalidateAutomaticDecisions();
				const metadata = await getStack().repository.read();
				const exhaustedName = metadata.accounts.find((account) => account.id === state.accountId)?.name ?? state.keyName;
				if (metadata.accounts.length <= 1) {
					const earliest = getEarliestQuotaReset(metadata, currentTime);
					const reset = earliest === undefined ? "an unknown reset time" : formatResetIn(Math.ceil((earliest - currentTime) / 1000));
					ctx.ui.notify(`OpenCode: ${exhaustedName} reached its plan quota; no other managed account is available. Earliest reset in ${reset}.`, "warning");
				}
				return;
			}

			if (state.responseHandled) {
				invalidateAutomaticDecisions();
				return;
			}
			const metadata = await getStack().repository.read();
			invalidateAutomaticDecisions();
			if (metadata.accounts.length <= 1) {
				ctx.ui.notify("OpenCode: Rate limited — no other managed account is available.", "warning");
			} else {
				ctx.ui.notify("OpenCode: Rate limited; rotation to another managed account is not available in this build yet.", "warning");
			}
		});

		pi.on("after_provider_response", async (event, ctx) => {
			if (ctx.model?.provider !== PROVIDER) return;
			watchdog?.response(event.status);
			if (event.status !== 429) return;
			if (watchdogRequestTimedOut) return;

			const state = getCurrentRequestState();
			if (!state) return;

			const target = await getActiveUsageTarget();
			const usage = await fetchOpenCodeGoUsage(target, fetchApi, options.timers);
			if (!isCurrentRequestState(state)) {
				invalidateAutomaticDecisions();
				return;
			}

			if (usage.ok && hasRateLimitedUsageWindow(usage)) {
				await blockAccount(state.accountId, getRateLimitedUntil(usage.usage, now(), DEFAULT_QUOTA_BLOCK_FALLBACK_MS), false);
				markResponseHandled(state);
				ctx.ui.notify(formatUsageStatus(usage), "warning");
				return;
			}

			const metadata = await getStack().repository.read();
			markResponseHandled(state);
			if (metadata.accounts.length <= 1) {
				ctx.ui.notify("OpenCode: HTTP 429 — no other managed account is available.", "warning");
			} else {
				// Multi-account rotation lands with the Slice 4 coordinator.
			}
		});

		pi.registerCommand("opencode", {
			description: "Manage OpenCode Go API key rotation",
			handler: async (args, ctx) => {
				const parts = args.trim().split(/\s+/).filter((part) => part.length > 0);
				const subcommand = parts[0] || "status";
				const indexArg = parseInt(parts[1] ?? "", 10);
				const force = parts.includes("--force");

				switch (subcommand) {
					case "status":
					case "list":
					case "ls": {
						const metadata = await getStack().repository.read();
						ctx.ui.notify(formatPoolStatus(metadata, now()), "info");
						break;
					}

					case "events":
					case "timeouts": {
						ctx.ui.notify(formatWatchdogEvents(watchdogEvents, now()), "info");
						break;
					}

					case "usage":
					case "quota": {
						const target = await getActiveUsageTarget();
						const usage = await fetchOpenCodeGoUsage(target, fetchApi, options.timers);
						ctx.ui.notify(formatUsageStatus(usage), usage.ok ? "info" : "warning");
						break;
					}

					case "use": {
						await useAccountNumber(ctx, indexArg, force);
						break;
					}

					case "next": {
						await nextAccount(ctx, force);
						break;
					}

					case "add": {
						ctx.ui.notify(ADD_REFUSAL, "warning");
						break;
					}

					case "capture":
					case "rename":
					case "import":
					case "export": {
						ctx.ui.notify(`OpenCode: /opencode ${subcommand} arrives in a later slice; nothing changed.`, "warning");
						break;
					}

					case "remove":
					case "rm": {
						await removeAccountNumber(ctx, indexArg);
						break;
					}

					case "reset": {
						invalidateAutomaticDecisions();
						try {
							await getStack().repository.update((draft) => {
								draft.quotaBlockedUntil = {};
								draft.backoff = {};
							});
						} catch (error) {
							ctx.ui.notify(`OpenCode: ${sanitizeForNotification(error instanceof Error ? error.message : "metadata write failed")}.`, "error");
							break;
						}
						await refreshMetadataPools();
						ctx.ui.notify("OpenCode: all quota blocks cleared.", "info");
						break;
					}

					case "watchdog": {
						const value = parts[1];
						if (!value || value === "status") {
							const metadata = await getStack().repository.read();
							const cfg = metadata.watchdog;
							const statusLine = cfg.enabled
								? `Watchdog: on (${Math.ceil(cfg.initialResponseMs / 1000)}s initial)`
								: "Watchdog: off";
							ctx.ui.notify(`${statusLine}\n${formatWatchdogEvents(watchdogEvents, now())}`, "info");
							return;
						}
						if (value === "stream") {
							ctx.ui.notify("OpenCode: watchdog stream-idle tuning arrives in a later slice.", "warning");
							return;
						}
						if (value === "on" || value === "off") {
							const enabled = value === "on";
							try {
								await getStack().repository.update((draft) => {
									draft.watchdog.enabled = enabled;
								});
							} catch (error) {
								ctx.ui.notify(`OpenCode: ${sanitizeForNotification(error instanceof Error ? error.message : "metadata write failed")}.`, "error");
								return;
							}
							if (!enabled) {
								stopWatchdog();
								resetWatchdogAbortState();
							}
							ctx.ui.notify(`OpenCode: watchdog ${enabled ? "enabled" : "disabled"}.`, "info");
							return;
						}
						const seconds = parseInt(value, 10);
						if (isNaN(seconds) || seconds < 1) {
							ctx.ui.notify("Usage: /opencode watchdog [status|on|off|<seconds>]", "warning");
							return;
						}
						try {
							await getStack().repository.update((draft) => {
								draft.watchdog.enabled = true;
								draft.watchdog.initialResponseMs = seconds * 1000;
							});
						} catch (error) {
							ctx.ui.notify(`OpenCode: ${sanitizeForNotification(error instanceof Error ? error.message : "metadata write failed")}.`, "error");
							return;
						}
						ctx.ui.notify(`OpenCode: watchdog enabled (${seconds}s initial).`, "info");
						break;
					}

					case "cooldown": {
						ctx.ui.notify("OpenCode: the legacy cooldown setting was replaced by metadata health state; use /opencode reset.", "warning");
						break;
					}

					default:
						ctx.ui.notify(HELP_TEXT, "info");
				}
			},
		});

		function cleanupLifecycleState(): void {
			invalidateAutomaticDecisions();
			requestState = undefined;
			stopWatchdog();
			resetWatchdogAbortState();
			clearWatchdogTimeoutGuard();
		}

		pi.on("agent_end", () => {
			cleanupLifecycleState();
		});

		pi.on("session_shutdown", () => {
			cleanupLifecycleState();
		});
	};
}

const extension = createOpencodeGoRotationExtension();
export default extension;
