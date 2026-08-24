// Slice 1 acceptance journey: secure persistent-auth auto-import on macOS.
//
// Child-process pi journey against a local scripted OpenCode Go server:
//   1. Persistent credential: a temporary PI_CODING_AGENT_DIR containing an
//      `auth.json` with a synthetic `opencode-go` key. On an empty managed
//      pool, the extension must adopt that key as managed account `default`
//      and complete a real `opencode-go/deepseek-v4-flash` request. The
//      synthetic key must never appear in extension-owned metadata, logs,
//      session output, captured child argv, or the server's recorded facts.
//      The managed copy is then verified in place: the test reads exactly
//      (service=pi-opencode-go-rotation, account=<full uuid>) via
//      `security find-generic-password -w` and compares it in memory with
//      the synthetic expected key — the returned value is never printed or
//      recorded.
//   2. Env-only credential: only OPENCODE_API_KEY, no auth.json. Pi must
//      still complete the request, and the extension must create no managed
//      account — either no metadata file, or a schema-valid metadata file
//      with zero accounts — and leave no copy of the key in any file.
//
// Keychain hygiene is do-no-harm: teardown deletes only the
// (service, accountId) pairs recorded in this test run's managed metadata,
// always under the exact extension service `pi-opencode-go-rotation` — never
// bare UUID accounts, unrelated services, or snapshot-derived candidates.
// No broad keychain snapshot is taken.
//
// Red today: the current extension imports the key under the name "auth"
// into a plaintext config file and imports the env-only credential too.
//
// macOS only (Keychain-backed managed storage is the slice's target); skips
// on other platforms or when the pi or security CLIs are unavailable.

import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const TEST_ROOT = dirname(fileURLToPath(import.meta.url));
const EXTENSION_PATH = join(TEST_ROOT, "..", "src", "index.ts");
const PROVIDER_HELPER_PATH = join(TEST_ROOT, "support", "slice1", "opencode-go-local-provider.ts");
const REPLY_MARKER = "slice1-ok";

// ---------------------------------------------------------------------------
// Harness pieces
// ---------------------------------------------------------------------------

interface CaptureRecord {
	method: string;
	url: string;
	authMatched: boolean;
	authPresent: boolean;
	streamRequested: boolean;
	model: string | null;
}

interface ScriptedServer {
	port: number;
	requests: CaptureRecord[];
	close(): Promise<void>;
}

function startScriptedServer(expectedAuth: string, capturePath: string): Promise<ScriptedServer> {
	const requests: CaptureRecord[] = [];
	writeFileSync(capturePath, "");
	const server = createServer((req, res) => {
		let body = "";
		req.on("data", (chunk) => body += String(chunk));
		req.on("end", () => {
			const auth = req.headers.authorization ?? "";
			let parsed: Record<string, unknown> = {};
			try {
				parsed = JSON.parse(body || "{}") as Record<string, unknown>;
			} catch {
				// non-JSON body: leave parsed empty
			}
			const record: CaptureRecord = {
				method: req.method ?? "",
				url: req.url ?? "",
				authMatched: auth === expectedAuth,
				authPresent: auth.length > 0,
				streamRequested: parsed.stream === true,
				model: typeof parsed.model === "string" ? parsed.model : null,
			};
			requests.push(record);
			// The capture file records only safe facts, never raw headers.
			writeFileSync(capturePath, JSON.stringify(record) + "\n", { flag: "a" });

			if (parsed.stream === true) {
				res.writeHead(200, {
					"content-type": "text/event-stream",
					"cache-control": "no-cache",
					connection: "keep-alive",
				});
				const chunk = (delta: string) => res.write(
					`data: ${JSON.stringify({
						id: "chatcmpl-slice1",
						object: "chat.completion.chunk",
						created: 0,
						model: "deepseek-v4-flash",
						choices: [{ index: 0, delta: { content: delta }, finish_reason: null }],
					})}\n\n`,
				);
				chunk("slice1-");
				chunk("ok");
				res.write(
					`data: ${JSON.stringify({
						id: "chatcmpl-slice1",
						object: "chat.completion.chunk",
						created: 0,
						model: "deepseek-v4-flash",
						choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
					})}\n\n`,
				);
				res.write("data: [DONE]\n\n");
				res.end();
				return;
			}
			res.writeHead(200, { "content-type": "application/json" });
			res.end(JSON.stringify({
				id: "chatcmpl-slice1",
				object: "chat.completion",
				created: 0,
				model: "deepseek-v4-flash",
				choices: [{ index: 0, message: { role: "assistant", content: REPLY_MARKER }, finish_reason: "stop" }],
				usage: { prompt_tokens: 4, completion_tokens: 2, total_tokens: 6 },
			}));
		});
	});
	return new Promise((resolve, reject) => {
		server.once("error", reject);
		server.listen(0, "127.0.0.1", () => {
			const { port } = server.address() as AddressInfo;
			resolve({
				port,
				requests,
				close: () => new Promise<void>((done) => server.close(() => done())),
			});
		});
	});
}

interface PiRun {
	exitCode: number | null;
	stdout: string;
	stderr: string;
	timedOut: boolean;
	argvSamples: string[];
}

async function runPiJourney(options: {
	piBin: string;
	agentDir: string;
	port: number;
	sessionId: string;
	extraEnv: Record<string, string>;
	removeEnv: readonly string[];
}): Promise<PiRun> {
	const env: Record<string, string> = {
		...process.env,
		PI_CODING_AGENT_DIR: options.agentDir,
		// Keeps the current extension's plaintext config inside the scanned root.
		PI_OPENCODE_ROTATION_CONFIG: join(options.agentDir, "opencode-keys.json"),
		OPENCODE_GO_LOCAL_PORT: String(options.port),
	};
	for (const name of options.removeEnv) delete env[name];
	Object.assign(env, options.extraEnv);

	const args = [
		options.piBin,
		"-p",
		"--no-extensions",
		"-e", PROVIDER_HELPER_PATH,
		"-e", EXTENSION_PATH,
		"--provider", "opencode-go",
		"--model", "opencode-go/deepseek-v4-flash",
		"--no-tools",
		"--no-skills",
		"--no-themes",
		"--no-context-files",
		"--offline",
		"--session-id", options.sessionId,
		`Reply with exactly: ${REPLY_MARKER}`,
	];

	const argvSamples: string[] = [];
	const sampler = setInterval(() => {
		try {
			const sample = spawnSync("ps", ["-axo", "command="], { encoding: "utf8", timeout: 2_000 });
			if (sample.stdout) argvSamples.push(String(sample.stdout));
		} catch {
			// sampling is best effort
		}
	}, 25);

	const child = spawn(args[0], args.slice(1), { env, stdio: ["ignore", "pipe", "pipe"] });
	let stdout = "";
	let stderr = "";
	child.stdout.on("data", (chunk) => stdout += String(chunk));
	child.stderr.on("data", (chunk) => stderr += String(chunk));

	const result = await new Promise<{ exitCode: number | null; timedOut: boolean }>((resolve, reject) => {
		const killTimer = setTimeout(() => {
			child.kill("SIGKILL");
			resolve({ exitCode: null, timedOut: true });
		}, 120_000);
		child.once("error", (error) => {
			clearTimeout(killTimer);
			reject(error);
		});
		child.once("close", (code) => {
			clearTimeout(killTimer);
			resolve({ exitCode: code, timedOut: false });
		});
	});
	clearInterval(sampler);

	return { ...result, stdout, stderr, argvSamples };
}

/** Recursively find files under `root` (relative paths) whose content contains `needle`. */
function findFilesContaining(root: string, needle: string, excludedRelativePaths: readonly string[]): string[] {
	const hits: string[] = [];
	const walk = (dir: string) => {
		for (const entry of readdirSync(dir, { withFileTypes: true })) {
			const full = join(dir, entry.name);
			const rel = relative(root, full);
			if (excludedRelativePaths.includes(rel)) continue;
			if (entry.isDirectory()) {
				walk(full);
			} else if (entry.isFile() && !entry.isSymbolicLink()) {
				try {
					if (readFileSync(full, "utf8").includes(needle)) hits.push(rel);
				} catch {
					// unreadable files are skipped; the walk itself stays live
				}
			}
		}
	};
	walk(root);
	return hits;
}

function assertNoKeyInPiOutput(run: PiRun, key: string, capturePath: string): void {
	assert.ok(!run.stdout.includes(key), "synthetic key leaked into pi stdout");
	assert.ok(!run.stderr.includes(key), "synthetic key leaked into pi stderr");
	assert.ok(!readFileSync(capturePath, "utf8").includes(key), "synthetic key leaked into the server capture file");
	const sampledArgv = run.argvSamples.join("\n");
	assert.ok(!sampledArgv.includes(key), "synthetic key leaked into a captured child process argv");
}

const MANAGED_METADATA_RELPATH = join("opencode-rotation", "accounts.json");

function readManagedMetadata(agentDir: string): unknown {
	const path = join(agentDir, MANAGED_METADATA_RELPATH);
	assert.ok(existsSync(path), `managed metadata missing at ${relative(tmpdir(), path)}`);
	return JSON.parse(readFileSync(path, "utf8")) as unknown;
}

function isUuid(value: string): boolean {
	return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}

// ---------------------------------------------------------------------------
// Keychain hygiene (do-no-harm: only (service, accountId) pairs recorded in
// this test run's managed metadata, under the exact extension service)
// ---------------------------------------------------------------------------

const KEYCHAIN_SERVICE = "pi-opencode-go-rotation";

interface ManagedMetadataShape {
	schemaVersion?: unknown;
	accounts?: Array<{ id?: unknown }>;
}

/**
 * Best-effort read of the managed metadata shape; undefined when the file is
 * absent or unparseable. Used by cleanup and the env-only branch, both of
 * which must tolerate the file being absent.
 */
function tryReadManagedMetadata(agentDir: string): ManagedMetadataShape | undefined {
	const path = join(agentDir, MANAGED_METADATA_RELPATH);
	if (!existsSync(path)) return undefined;
	try {
		return JSON.parse(readFileSync(path, "utf8")) as ManagedMetadataShape;
	} catch {
		return undefined;
	}
}

/**
 * Do-no-harm Keychain cleanup: delete exactly the (service, accountId) pairs
 * recorded in this test run's managed metadata, always under the exact
 * extension service `pi-opencode-go-rotation`. Never touches bare UUID
 * accounts or unrelated services; no broad keychain snapshot is taken.
 */
function cleanupManagedKeychainItems(agentDir: string): void {
	const metadata = tryReadManagedMetadata(agentDir);
	if (!metadata) return;
	for (const account of metadata.accounts ?? []) {
		if (typeof account.id === "string" && isUuid(account.id)) {
			spawnSync("security", ["delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account.id], { timeout: 5_000 });
		}
	}
}

/** Metadata-driven cleanup across every journey agent dir under `root`. */
function cleanupAllManagedKeychainItems(root: string): void {
	for (const entry of readdirSync(root, { withFileTypes: true })) {
		if (entry.isDirectory()) cleanupManagedKeychainItems(join(root, entry.name));
	}
}

/**
 * Read the stored secret for exactly (service, account) via
 * `security find-generic-password -w`; undefined when the item is absent or
 * unreadable. Callers compare the value in memory; it is never printed or
 * recorded.
 */
function readKeychainPassword(service: string, account: string): string | undefined {
	const result = spawnSync(
		"security",
		["find-generic-password", "-s", service, "-a", account, "-w"],
		{ encoding: "utf8", timeout: 15_000 },
	);
	if (result.status !== 0) return undefined;
	const value = String(result.stdout ?? "").trim();
	return value.length > 0 ? value : undefined;
}

function findPiCandidates(): string[] {
	const explicit = process.env.PI_TEST_PI_BIN;
	if (explicit) return [explicit];
	const candidates: string[] = [];
	const probe = spawnSync("sh", ["-lc", "type -a pi"], { encoding: "utf8", timeout: 5_000 });
	if (probe.status === 0 && probe.stdout) {
		for (const line of String(probe.stdout).split("\n")) {
			const match = /^pi is (.+)$/.exec(line.trim());
			if (match) candidates.push(match[1]);
		}
	}
	return candidates;
}

interface JourneyPiResolution {
	readonly ok: true;
	readonly piBin: string;
}

function resolveJourneyPi(): { ok: true; piBin: string } | { ok: false; reason: string } {
	// Some PATH entries (e.g. this repo's node_modules/.bin) expose an older pi
	// CLI than the 0.84 runtime API this journey targets; take the first 0.84+.
	const seen: string[] = [];
	for (const candidate of findPiCandidates()) {
		const version = spawnSync(candidate, ["--version"], { encoding: "utf8", timeout: 15_000 });
		const text = `${version.stdout ?? ""}${version.stderr ?? ""}`.trim();
		const match = /^(\d+)\.(\d+)\.(\d+)/.exec(text);
		if (!match) {
			seen.push("unparseable");
			continue;
		}
		const [major, minor] = [Number(match[1]), Number(match[2])];
		seen.push(`${major}.${minor}`);
		if (major >= 1 || (major === 0 && minor >= 84)) {
			return { ok: true, piBin: candidate };
		}
	}
	return { ok: false, reason: `no pi >= 0.84 on PATH (found: ${seen.join(", ") || "none"})` };
}

function isJourneyPossible(piBin: string): { possible: true } | { possible: false; reason: string } {
	const securityCheck = spawnSync("sh", ["-lc", "command -v security"], { encoding: "utf8", timeout: 5_000 });
	if (securityCheck.status !== 0) return { possible: false, reason: "security CLI unavailable" };
	return { possible: true };
}

function syntheticKey(purpose: string): string {
	return `sk-slice1-${purpose}-${randomBytes(8).toString("hex")}`;
}

// ---------------------------------------------------------------------------
// Acceptance journey
// ---------------------------------------------------------------------------

test("slice 1: secure persistent-auth auto-import journey (macOS)", async (t) => {
	const isMac = process.platform === "darwin";
	if (!isMac) {
		t.skip("slice 1 targets the macOS Keychain backend");
		return;
	}

	// Preflight: resolve a 0.84+ pi CLI and check for the security CLI.
	const resolved = resolveJourneyPi();
	if (!resolved.ok) {
		t.skip(resolved.reason);
		return;
	}
	const piBin = resolved.piBin;
	const preflight = isJourneyPossible(piBin);
	if (!preflight.possible) {
		t.skip(preflight.reason);
		return;
	}

	const tempRoot = mkdtempSync(join(tmpdir(), "pi-slice1-"));
	try {
		await t.test("persistent auth.json key is adopted as managed `default` without leaking", async () => {
			const journeyKey = syntheticKey("persist");
			const agentDir = join(tempRoot, "agent-persistent");
			mkdirSync(agentDir, { recursive: true });
			writeFileSync(
				join(agentDir, "auth.json"),
				JSON.stringify({ "opencode-go": { type: "api_key", key: journeyKey } }),
				{ mode: 0o600 },
			);

			const capturePath = join(tempRoot, "capture-persistent.jsonl");
			const server = await startScriptedServer(`Bearer ${journeyKey}`, capturePath);
			try {
				const run = await runPiJourney({
					piBin,
					agentDir,
					port: server.port,
					sessionId: randomBytes(4).toString("hex"),
					extraEnv: {},
					// The persistent journey must not be polluted by the caller env.
					removeEnv: ["OPENCODE_API_KEY"],
				});

				// 1) The real Pi request succeeds, once, with the adopted key.
				assert.equal(run.exitCode, 0, `pi exited ${run.exitCode}${run.timedOut ? " (timeout)" : ""}`);
				assert.ok(run.stdout.includes(REPLY_MARKER), "pi output does not contain the scripted reply");
				assert.equal(server.requests.length, 1, "expected exactly one provider request");
				assert.equal(server.requests[0].authMatched, true, "request did not carry the persistent auth.json key");

				// 2) The persistent credential is adopted as managed account `default`.
				const metadata = readManagedMetadata(agentDir) as {
					schemaVersion?: unknown;
					accounts?: Array<{ id?: unknown; name?: unknown; origin?: unknown }>;
				};
				assert.equal(metadata.schemaVersion, 2, "managed metadata schemaVersion");
				assert.equal(metadata.accounts?.length, 1, "managed metadata must contain exactly one account");
				assert.equal(metadata.accounts?.[0].name, "default", "adopted account must be named `default`");
				assert.equal(metadata.accounts?.[0].origin, "auth-json", "adopted account must originate from the persistent auth.json");

				// 3) The managed copy must actually live in the Keychain: parse the
				//    managed account's full UUID and read exactly
				//    (service=pi-opencode-go-rotation, account=<id>) via
				//    `security find-generic-password -w`, then assert in memory that
				//    it equals the synthetic expected key. The returned value is
				//    never printed or recorded.
				const accountId = metadata.accounts?.[0].id;
				assert.equal(typeof accountId, "string", "adopted account must record a full UUID id");
				assert.ok(isUuid(accountId as string), "adopted account id must be a full UUID");
				const storedSecret = readKeychainPassword(KEYCHAIN_SERVICE, accountId as string);
				assert.ok(storedSecret !== undefined, "no Keychain item at (service=pi-opencode-go-rotation, account=<id>)");
				assert.ok(storedSecret === journeyKey, "managed Keychain item does not hold the expected synthetic key");

				// 4) The synthetic key never lands in extension-owned metadata,
				//    logs, session output, server facts, or child argv. The only
				//    permitted plaintext holder is pi's own auth.json.
				const leaks = findFilesContaining(agentDir, journeyKey, ["auth.json"]);
				assert.deepEqual(leaks, [], `synthetic key found in managed files: ${leaks.join(", ")}`);
				assertNoKeyInPiOutput(run, journeyKey, capturePath);
			} finally {
				await server.close();
				cleanupManagedKeychainItems(agentDir);
			}
		});

		await t.test("env-only credential stays unmanaged and functional", async () => {
			const journeyKey = syntheticKey("env");
			const agentDir = join(tempRoot, "agent-env-only");
			mkdirSync(agentDir, { recursive: true });
			// Deliberately no auth.json: OPENCODE_API_KEY is the only credential.

			const capturePath = join(tempRoot, "capture-env.jsonl");
			const server = await startScriptedServer(`Bearer ${journeyKey}`, capturePath);
			try {
				const run = await runPiJourney({
					piBin,
					agentDir,
					port: server.port,
					sessionId: randomBytes(4).toString("hex"),
					extraEnv: { OPENCODE_API_KEY: journeyKey },
					removeEnv: [],
				});

				// 4a) Pi still succeeds with its normal unmanaged credential.
				assert.equal(run.exitCode, 0, `pi exited ${run.exitCode}${run.timedOut ? " (timeout)" : ""}`);
				assert.ok(run.stdout.includes(REPLY_MARKER), "pi output does not contain the scripted reply");
				assert.equal(server.requests.length, 1, "expected exactly one provider request");
				assert.equal(server.requests[0].authMatched, true, "request did not carry the env credential");

				// 4b) No managed account is created or imported (do-no-harm): either
				//     no metadata file exists, or a schema-valid metadata file with
				//     zero accounts. Either way there is no managed account and no
				//     copy of the synthetic key in any file.
				const metadata = tryReadManagedMetadata(agentDir);
				if (metadata !== undefined) {
					assert.equal(metadata.schemaVersion, 2, "env-only managed metadata must be schemaVersion 2");
					assert.ok(
						Array.isArray(metadata.accounts) && metadata.accounts.length === 0,
						"env-only credential must not create managed accounts",
					);
				}
				const leaks = findFilesContaining(agentDir, journeyKey, []);
				assert.deepEqual(leaks, [], `env-only credential leaked into managed files: ${leaks.join(", ")}`);
				assertNoKeyInPiOutput(run, journeyKey, capturePath);
			} finally {
				await server.close();
				cleanupManagedKeychainItems(agentDir);
			}
		});
	} finally {
		cleanupAllManagedKeychainItems(tempRoot);
		rmSync(tempRoot, { recursive: true, force: true });
	}
});