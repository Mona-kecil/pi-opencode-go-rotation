// Direct, read-only reader for Pi's persistent `auth.json` credential.
//
// Isolation rules:
//   - Reads only `auth.json` beneath `PI_CODING_AGENT_DIR` or the default Pi
//     agent directory (~/.pi/agent). It never consults environment variables,
//     runtime overrides, provider fallback values, or another provider, so an
//     OPENCODE_API_KEY-only environment is never mistaken for a managed pool
//     credential.
//   - Read-only: auth.json is never written or rewritten.
//   - `unsupported` covers non-api-key credential entries (e.g. OAuth).

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { type PersistentCredentialReader, type StoredPiCredential } from "../contracts.ts";
import { getAgentDir } from "./metadata.ts";

export function getAuthJsonPath(agentDir = getAgentDir()): string {
	return join(agentDir, "auth.json");
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

export class FileAuthJsonReader implements PersistentCredentialReader {
	readonly path: string;

	constructor(path = getAuthJsonPath()) {
		this.path = path;
	}

	async readOpenCodeGo(): Promise<StoredPiCredential> {
		if (!existsSync(this.path)) return { status: "absent" };

		let parsed: unknown;
		try {
			parsed = JSON.parse(readFileSync(this.path, "utf-8"));
		} catch {
			return { status: "unreadable", message: "Pi auth.json could not be read as JSON" };
		}
		if (!isRecord(parsed)) return { status: "unreadable", message: "Pi auth.json is not an object" };

		const entry = parsed["opencode-go"];
		if (!isRecord(entry)) return { status: "absent" };
		if (entry.type !== "api_key") return { status: "unsupported" };
		if (typeof entry.key !== "string" || entry.key.length === 0) {
			return { status: "unreadable", message: "Pi auth.json opencode-go entry has no usable API key" };
		}
		return { status: "api-key", secret: entry.key };
	}
}

/** Default reader bound to the current agent directory. */
export function createAuthJsonReader(): PersistentCredentialReader {
	return new FileAuthJsonReader();
}
