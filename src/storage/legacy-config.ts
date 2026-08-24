// Detection of the outdated plaintext key store.
//
// The pre-slice extension persisted every managed OpenCode Go key in plaintext
// at `PI_OPENCODE_ROTATION_CONFIG` (default `~/.pi/agent/opencode-keys.json`).
// The secure fork must never auto-migrate an unknown legacy plaintext file and
// must never rewrite or delete it. When one is present, the extension stops
// managing the pool and shows explicit safe guidance. The file is only *probed
// for existence* -- its contents (which may hold secrets) are never read.

import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export const LEGACY_CONFIG_PATH_ENV = "PI_OPENCODE_ROTATION_CONFIG";
const LEGACY_CONFIG_DEFAULT_RELPATH = join(".pi", "agent", "opencode-keys.json");

export function resolveLegacyConfigPath(): string {
	return process.env[LEGACY_CONFIG_PATH_ENV] ?? join(homedir(), LEGACY_CONFIG_DEFAULT_RELPATH);
}

export type LegacyConfigPresence = { readonly detected: true } | { readonly detected: false };

/** True when a legacy plaintext config file exists at the legacy location. */
export function detectLegacyPlaintextConfig(): LegacyConfigPresence {
	const path = resolveLegacyConfigPath();
	if (path.length === 0) return { detected: false };
	try {
		return existsSync(path) ? { detected: true } : { detected: false };
	} catch {
		return { detected: false };
	}
}

/** Safe user guidance; contains no path, no key material, and no machine facts. */
export const LEGACY_CONFIG_GUIDANCE =
	"A legacy plaintext OpenCode Go key file was detected. Secure migration is intentionally " +
	"disabled. Remove the legacy opencode-keys.json file (or move it aside) and restart Pi to " +
	"enable the secure managed pool. No key was read, rewritten, or deleted.";
