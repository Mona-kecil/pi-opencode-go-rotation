// Frozen shared value types and module contracts for the OpenCode Go rotation fork.

import { randomUUID } from "node:crypto";
//
// Authority: PARALLEL-CONTRACT.md. These signatures are read-only after Slice 1;
// later slices import from here and from the boundary modules described in the
// shared module map. Security invariants from ROADMAP.md take priority over
// implementation convenience. No secret may be added to a type merely to
// simplify testing or serialization.

declare const accountIdBrand: unique symbol;

/**
 * A full, extension-generated UUID v4. Production code must obtain values through
 * {@link toAccountId} (validates and brands) or {@link newAccountId} (generates).
 */
export type AccountId = string & { readonly [accountIdBrand]: true };

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** True when `value` is a canonical full UUID string. */
export function isUuidString(value: string): boolean {
	return UUID_RE.test(value);
}

/** Brand a validated full UUID string as an {@link AccountId}. Throws otherwise. */
export function toAccountId(value: string): AccountId {
	if (!isUuidString(value)) {
		throw new Error("Account IDs must be full UUIDs");
	}
	return value as AccountId;
}

/**
 * Generate a fresh full UUID suitable for branding as an AccountId. Imported from
 * `node:crypto` so no test double is involved in producing real stable IDs.
 */
export function newAccountId(): AccountId {
	return toAccountId(randomUUID());
}

export type AccountOrigin = "auth-json" | "masked-input" | "capture" | "manifest";

export interface AccountMeta {
	readonly id: AccountId;
	name: string;
	readonly createdAt: number;
	readonly origin: AccountOrigin;
	secretState: "present" | "missing";
}

export type BackoffLevel = 1 | 2 | 3;

export interface BackoffState {
	level: BackoffLevel;
	until: number;
}

export interface WatchdogSettings {
	enabled: boolean;
	initialResponseMs: number;
	streamIdleMs: number;
}

/** Schema-v2 pool metadata. Labels are mutable; IDs are stable and full UUIDs. */
export interface PoolMetadata {
	readonly schemaVersion: 2;
	revision: number;
	accounts: AccountMeta[];
	activeAccountId?: AccountId;
	backoff: Partial<Record<AccountId, BackoffState>>;
	quotaBlockedUntil: Partial<Record<AccountId, number>>;
	watchdog: WatchdogSettings;
}

// --- Secret backend ---------------------------------------------------------

export type SecretReadResult =
	| { readonly status: "ok"; readonly secret: string }
	| { readonly status: "missing" }
	| {
			readonly status: "unreadable";
			readonly code: "access-denied" | "locked" | "invalid-permissions" | "io-error";
			readonly message: string;
		};

export interface SecretBackend {
	read(accountId: AccountId): Promise<SecretReadResult>;
	write(accountId: AccountId, secret: string): Promise<void>;
	delete(accountId: AccountId): Promise<void>;
}

// --- Metadata repository ----------------------------------------------------

export interface MetadataRepository {
	read(): Promise<Readonly<PoolMetadata>>;
	update<T>(mutation: (draft: PoolMetadata) => T): Promise<{ readonly metadata: Readonly<PoolMetadata>; readonly result: T }>;
}

// --- Persistent Pi credential reader ---------------------------------------

export type StoredPiCredential =
	| { readonly status: "api-key"; readonly secret: string }
	| { readonly status: "absent" }
	| { readonly status: "unsupported" }
	| { readonly status: "unreadable"; readonly message: string };

export interface PersistentCredentialReader {
	readOpenCodeGo(): Promise<StoredPiCredential>;
}

// --- Credential selection ---------------------------------------------------

export type CredentialSelection =
	| {
			readonly status: "selected";
			readonly accountId: AccountId;
			readonly accountName: string;
			readonly secret: string;
			readonly metadataRevision: number;
		}
	| {
			readonly status: "none";
			readonly reason: "empty-pool" | "all-unavailable" | "no-readable-secret";
			readonly earliestRecoveryAt?: number;
		};

// --- Runtime credential application ----------------------------------------

export type RuntimeApplyResult =
	| { readonly status: "applied" }
	| { readonly status: "unsupported"; readonly message: string }
	| { readonly status: "failed"; readonly message: string };

export interface RuntimeCredentialApplier {
	apply(provider: "opencode-go", secret: string): Promise<RuntimeApplyResult>;
	clear(provider: "opencode-go"): Promise<RuntimeApplyResult>;
}

// --- Failure observation & rotation decisions -------------------------------

export type FailureObservation =
	| {
			readonly kind: "confirmed-quota";
			readonly accountId: AccountId;
			readonly requestEpoch: number;
			readonly blockedUntil: number;
			readonly source: "usage-endpoint" | "message";
		}
	| {
			readonly kind: "ambiguous-429";
			readonly accountId: AccountId;
			readonly requestEpoch: number;
		}
	| {
			readonly kind: "watchdog-stall";
			readonly accountId: AccountId;
			readonly requestEpoch: number;
			readonly phase: "initial-response" | "stream-idle";
			readonly idleMs: number;
		};

export type RotationReason = "confirmed-quota" | "ambiguous-429" | "watchdog-stall" | "manual";

export type RotationDecision =
	| {
			readonly status: "rotated";
			readonly fromAccountId: AccountId;
			readonly fromName: string;
			readonly toAccountId: AccountId;
			readonly toName: string;
			readonly reason: RotationReason;
			readonly retryable: boolean;
		}
	| {
			readonly status: "stopped";
			readonly reason: "all-unavailable" | "no-readable-secret" | "runtime-apply-failed";
			readonly earliestRecoveryAt?: number;
			readonly retryable: false;
		}
	| {
			readonly status: "stale";
			readonly retryable: false;
		}
	| {
			readonly status: "ignored";
			readonly retryable: false;
		};

export interface RequestIdentity {
	readonly epoch: number;
	readonly accountId: AccountId;
	readonly metadataRevision: number;
}

export interface RotationCoordinator {
	beginRequest(now: number): Promise<CredentialSelection>;
	observeFailure(observation: FailureObservation, now: number): Promise<RotationDecision>;
	recordSuccess(identity: RequestIdentity, now: number): Promise<void>;
	use(accountId: AccountId, options: { force: boolean }, now: number): Promise<RotationDecision>;
	next(options: { force: boolean }, now: number): Promise<RotationDecision>;
}

// --- Backoff policy (pure) --------------------------------------------------

export interface BackoffPolicy {
	apply(previous: BackoffState | undefined, now: number): BackoffState;
	reset(): undefined;
}

// --- Watchdog ---------------------------------------------------------------

export interface WatchdogTimeout {
	readonly phase: "initial-response" | "stream-idle";
	readonly elapsedMs: number;
	readonly idleMs: number;
	readonly lastStatus?: number;
}

export interface ProviderWatchdog {
	start(settings: WatchdogSettings, onTimeout: (event: WatchdogTimeout) => void): void;
	response(status: number): void;
	streamActivity(): void;
	stop(): void;
}

// --- Clock and timers -------------------------------------------------------

export interface Clock {
	now(): number;
}

export interface TimerScheduler {
	setTimeout(callback: () => void, delayMs: number): unknown;
	clearTimeout(handle: unknown): void;
}

// --- Safe reporting ---------------------------------------------------------

export interface SafeReporter {
	poolStatus(snapshot: Readonly<PoolMetadata>, now: number): void;
	rotation(decision: Exclude<RotationDecision, { status: "stale" | "ignored" }>): void;
	backendError(accountName: string, message: string): void;
	clear(): void;
}

// --- Command boundary -------------------------------------------------------

export interface SafeCommandContext {
	readonly mode: "tui" | "rpc" | "json" | "print";
	readonly isIdle: boolean;
	notify(message: string, level: "info" | "warning" | "error"): void;
}

export interface OpencodeCommandHandler {
	execute(args: string, context: SafeCommandContext): Promise<void>;
}

// --- Account service (Slice 3 owns the implementation) ----------------------

export type AddAccountResult =
	| { readonly status: "added"; readonly account: AccountMeta }
	| { readonly status: "duplicate"; readonly existing: AccountMeta };

export interface AccountService {
	list(): Promise<readonly AccountMeta[]>;
	add(name: string, secret: string, origin: Exclude<AccountOrigin, "manifest">): Promise<AddAccountResult>;
	rename(accountId: AccountId, newName: string): Promise<AccountMeta>;
	remove(accountId: AccountId): Promise<void>;
	reconcileSecretState(accountId: AccountId): Promise<AccountMeta>;
}

// --- Transfer manifest (Slice 7 owns serialization) --------------------------

export interface PoolManifestV1 {
	readonly manifestVersion: 1;
	readonly accounts: readonly {
		readonly id: string;
		readonly name: string;
		readonly createdAt: number;
	}[];
	readonly watchdog: WatchdogSettings;
}
