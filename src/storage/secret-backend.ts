// Secret-backend contract and platform factory.
//
// Owned by the integration owner after Slice 1 merges. The backend is derived
// from the local operating system and is never exported as account metadata.
// Slice 1 implements the macOS Keychain backend; Linux and WSL ship in Slice 2.
// No insecure fallback exists: on a platform without a supported backend the
// factory returns null and the managed pool stays empty (do-no-harm).

import { type SecretBackend } from "../contracts.ts";
import { MacosKeychainBackend } from "./macos-keychain.ts";

export class SecretValidationError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "SecretValidationError";
	}
}

/**
 * Validate an API key before any backend invocation. Rejects empty, multiline,
 * or whitespace-bearing secrets: passing such secrets through a child-process
 * stdin boundary would be unsafe. OpenCode Go keys are single-line tokens.
 */
export function validateSecret(secret: string): void {
	if (typeof secret !== "string" || secret.length === 0) {
		throw new SecretValidationError("Secret must be a non-empty string");
	}
	if (/[\s\u200b-\u200d\u2060\ufeff]/.test(secret)) {
		throw new SecretValidationError("Secret must not contain whitespace or zero-width characters");
	}
	if (secret.length > 4096) {
		throw new SecretValidationError("Secret is unreasonably long");
	}
}

/** Is this platform able to provide a managed secret backend for Slice 1? */
export function isManagedSecretBackendSupported(platform = process.platform): boolean {
	return platform === "darwin";
}

/** Build the platform secret backend, or null when unsupported (Slice 2 covers Linux/WSL). */
export function createSecretBackend(): SecretBackend | null {
	if (process.platform !== "darwin") return null;
	return new MacosKeychainBackend();
}
