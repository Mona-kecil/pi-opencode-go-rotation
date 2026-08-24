// Frozen in-memory SecretBackend for feature tests.
//
// Satisfies the Slice 1 secret-backend contract: `missing` means the item does
// not exist; denied/locked storage is `unreadable`. It records operation counts
// and exposes a `secrets()` copy so tests can assert lifecycle without ever
// printing key material. Frozen after Slice 1 -- later slices consume it.

import { type AccountId, type SecretBackend, type SecretReadResult } from "../../src/contracts.ts";
import { validateSecret } from "../../src/storage/secret-backend.ts";

export interface FakeBackendBehavior {
	/** When set, `rejectWrites` makes write throw this message. */
	rejectWrites?: string;
	/** When set, `rejectReads` makes read throw this message. */
	rejectReads?: string;
	/** Per-account override returning a synthetic unreadable result. */
	unreadable?: Partial<Record<AccountId, { code: "access-denied" | "locked" | "invalid-permissions" | "io-error"; message: string }>>;
}

export class FakeSecretBackend implements SecretBackend {
	behavior: FakeBackendBehavior = {};
	private readonly store = new Map<AccountId, string>();
	reads = 0;
	writes = 0;
	deletes = 0;

	seed(accountId: AccountId, secret: string): void {
		this.store.set(accountId, secret);
	}

	/** Copy of stored secrets keyed by account; never printed by tests. */
	secrets(): Map<AccountId, string> {
		return new Map(this.store);
	}

	async read(accountId: AccountId): Promise<SecretReadResult> {
		this.reads++;
		if (this.behavior.rejectReads) throw new Error(this.behavior.rejectReads);
		const override = this.behavior.unreadable?.[accountId];
		if (override) return { status: "unreadable", ...override };
		const secret = this.store.get(accountId);
		return secret === undefined ? { status: "missing" } : { status: "ok", secret };
	}

	async write(accountId: AccountId, secret: string): Promise<void> {
		this.writes++;
		if (this.behavior.rejectWrites) throw new Error(this.behavior.rejectWrites);
		validateSecret(secret);
		this.store.set(accountId, secret);
	}

	async delete(accountId: AccountId): Promise<void> {
		this.deletes++;
		this.store.delete(accountId);
	}
}
