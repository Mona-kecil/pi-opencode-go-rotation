// Slice 1 acceptance support: points pi's built-in `opencode-go` provider at the
// slice's local scripted OpenCode server so a real child-process pi journey can
// run fully offline with synthetic keys. This file is loaded by pi itself via
// `-e` and is not part of the production extension under test.
//
// The provider is registered under the real provider id `opencode-go` with the
// real model id `deepseek-v4-flash`; only the base URL is redirected.

interface MinimalExtensionApi {
	registerProvider(
		providerId: string,
		config: {
			baseUrl?: string;
			api?: string;
			models?: Array<Record<string, unknown>>;
		},
	): void;
}

export default function (pi: MinimalExtensionApi): void {
	const port = process.env.OPENCODE_GO_LOCAL_PORT;
	if (!port) {
		throw new Error("OPENCODE_GO_LOCAL_PORT is required");
	}
	pi.registerProvider("opencode-go", {
		baseUrl: `http://127.0.0.1:${port}`,
		api: "openai-completions",
		models: [
			{
				id: "deepseek-v4-flash",
				name: "DeepSeek V4 Flash (slice-1 scripted)",
				reasoning: false,
				input: ["text"],
				cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
				contextWindow: 1024,
				maxTokens: 128,
			},
		],
	});
}