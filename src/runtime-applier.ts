// Awaited, feature-detected runtime credential application.
//
// Slice 1 targets the installed Pi 0.84.2 API: `ctx.modelRegistry` is a
// ModelRegistry whose `.runtime` is a ModelRuntime exposing
// `setRuntimeApiKey(provider, key): Promise<void>` and
// `removeRuntimeApiKey(provider): Promise<void>`. Access is structural and
// feature-detected so a future Pi change fails safely (`unsupported`) instead
// of throwing across an undocumented field. The older sync `authStorage`/`runtime`
// store shape is also honoured for compatibility with earlier harnesses.
//
// The integration layer calls only this module with `provider: "opencode-go"`;
// the secret is never serialized, logged, or included in thrown error data.

import { type RuntimeApplyResult } from "./contracts.ts";

export const RUNTIME_PROVIDER = "opencode-go";

/** Fixed safe result for any non-`opencode-go` provider, enforced at runtime. */
const OTHER_PROVIDER_RESULT: RuntimeApplyResult = {
	status: "unsupported",
	message: "Runtime credential operations are supported only for the opencode-go provider",
};

export interface RuntimeKeyStoreLike {
	setRuntimeApiKey(provider: string, key: string): unknown;
	removeRuntimeApiKey?(provider: string): unknown;
}

interface RegistryShape {
	authStorage?: RuntimeKeyStoreLike;
	runtime?: RuntimeKeyStoreLike;
}

const HOME_PREFIX_RE = /\/Users\/[^/]+/g;

/** Sanitize an error message so it can never contain a secret or a home path. */
export function sanitizeRuntimeError(error: unknown, secret?: string): string {
	let text = "Runtime credential application failed";
	if (error instanceof Error && error.message) text = error.message;
	else if (typeof error === "string") text = error;
	text = text.replace(HOME_PREFIX_RE, "~").replace(/\s+/g, " ").trim();
	if (secret && secret.length > 0) {
		try {
			text = text.split(secret).join("[redacted]");
		} catch {
			// defensive: never fail while redacting
		}
	}
	if (text.length === 0 || text.length > 500) text = "Runtime credential application failed";
	return text;
}

/** Locate a usable runtime key store on the model registry, or undefined. */
export function detectRuntimeKeyStore(registry: unknown): RuntimeKeyStoreLike | undefined {
	if (registry === null || typeof registry !== "object") return undefined;
	const shape = registry as RegistryShape;
	const candidates = [shape.runtime, shape.authStorage];
	for (const candidate of candidates) {
		if (candidate && typeof candidate.setRuntimeApiKey === "function") return candidate;
	}
	return undefined;
}

async function settleResult(result: unknown): Promise<void> {
	if (result === undefined || result === null || typeof (result as { then?: unknown }).then !== "function") return;
	try {
		await (result as Promise<unknown>);
	} catch {
		// The caller rethrows a sanitized RuntimeApplyResult; raw rejection
		// payloads (which could embed the secret) never propagate here.
		throw new Error("runtime credential store rejected the operation");
	}
}

export async function applyRuntimeCredential(
	registry: unknown,
	provider: string,
	secret: string,
): Promise<RuntimeApplyResult> {
	// Runtime guard: the literal type alone is a compile-time convenience; a
	// cast or plain-JS caller must not apply another provider's credential.
	// This path never touches the store and returns a fixed safe result.
	if (provider !== RUNTIME_PROVIDER) {
		return OTHER_PROVIDER_RESULT;
	}
	const store = detectRuntimeKeyStore(registry);
	if (!store) {
		return {
			status: "unsupported",
			message: "The installed Pi does not expose a runtime credential API; managed credentials cannot be applied",
		};
	}
	try {
		await settleResult(store.setRuntimeApiKey(provider, secret));
		return { status: "applied" };
	} catch (error) {
		return { status: "failed", message: sanitizeRuntimeError(error, secret) };
	}
}

export async function clearRuntimeCredential(
	registry: unknown,
	provider: string,
): Promise<RuntimeApplyResult> {
	// Runtime guard (see applyRuntimeCredential): no store call for another
	// provider, and a fixed safe result.
	if (provider !== RUNTIME_PROVIDER) {
		return OTHER_PROVIDER_RESULT;
	}
	const store = detectRuntimeKeyStore(registry);
	if (!store) {
		return {
			status: "unsupported",
			message: "The installed Pi does not expose a runtime credential API; managed credentials cannot be cleared",
		};
	}
	if (typeof store.removeRuntimeApiKey !== "function") {
		return { status: "unsupported", message: "The installed Pi runtime cannot clear a managed credential" };
	}
	try {
		await settleResult(store.removeRuntimeApiKey(provider));
		return { status: "applied" };
	} catch (error) {
		return { status: "failed", message: sanitizeRuntimeError(error) };
	}
}
