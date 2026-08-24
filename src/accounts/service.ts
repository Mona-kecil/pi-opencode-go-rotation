// Account lifecycle contract boundary.
//
// Slice 1 freezes this interface; Slice 3 owns the implementation
// (`/opencode add|capture|rename|remove|status`). The extension's Slice 1
// auto-import path follows the same lifecycle ordering: write the secret, then
// add metadata, rolling the secret back if metadata persistence fails.
//
// No implementation lives here yet: placeholder methods that pretend behavior
// exists are forbidden by the roadmap delivery discipline.

export type {
	AccountService,
	AddAccountResult,
	AccountMeta,
	AccountOrigin,
	AccountId,
} from "../contracts.ts";
