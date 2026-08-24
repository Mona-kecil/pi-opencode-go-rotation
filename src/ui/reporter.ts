// Safe status and notification rendering boundary.
//
// Owned by the integration owner after Slice 1 merges. Status and notification
// strings contain account labels only -- never IDs, keys, key prefixes,
// absolute paths, or raw provider bodies. This module exposes the frozen
// `SafeReporter` contract plus the Slice 1 pool-status formatter.

import { type PoolMetadata } from "../contracts.ts";

export { type SafeReporter } from "../contracts.ts";

export function formatDuration(seconds: number): string {
	if (seconds <= 0) return "now";
	const days = Math.floor(seconds / 86_400);
	const hours = Math.floor((seconds % 86_400) / 3_600);
	const minutes = Math.ceil((seconds % 3_600) / 60);
	if (days > 0) return hours > 0 ? `${days}d ${hours}h` : `${days}d`;
	if (hours > 0) return minutes > 0 ? `${hours}h ${minutes}m` : `${hours}h`;
	return minutes > 0 ? `${minutes}m` : "less than 1m";
}

export function formatPoolStatus(snapshot: Readonly<PoolMetadata>, now: number): string {
	const watchdog = snapshot.watchdog;
	const watchdogLine = watchdog.enabled
		? `Watchdog: on (${formatDuration(Math.ceil(watchdog.initialResponseMs / 1000))} initial)`
		: "Watchdog: off";
	if (snapshot.accounts.length === 0) {
		return `No managed OpenCode Go accounts.\n${watchdogLine}`;
	}
	const lines = snapshot.accounts.map((account) => {
		const marker = account.id === snapshot.activeAccountId ? "→" : " ";
		let tag = "";
		const quotaReset = snapshot.quotaBlockedUntil[account.id];
		if (quotaReset !== undefined && quotaReset > now) {
			tag = ` [quota-blocked ${formatDuration(Math.ceil((quotaReset - now) / 1000))}]`;
		} else if (account.secretState === "missing") {
			tag = " [missing-secret]";
		}
		return `${marker} ${account.name}${tag}`;
	});
	return `${lines.join("\n")}\n${watchdogLine}`;
}
