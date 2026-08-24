// Frozen deterministic clock and timer helpers for feature tests.
//
// Feature modules never call Date.now/setTimeout/clearTimeout directly; tests
// inject these. The acceptance journey runs its own child-process pi with real
// timers; these helpers drive the focused feature tests deterministically.

import type { ClockApi, TimerApi } from "../../src/index.ts";

export class FakeClock implements ClockApi {
	private time = 0;

	now(): number {
		return this.time;
	}

	advance(ms: number): void {
		this.time += ms;
	}

	set timeMs(ms: number) {
		this.time = ms;
	}
}

interface TimerEntry {
	callback: () => void;
	ms: number;
}

export class FakeTimers implements TimerApi {
	private nextId = 1;
	private readonly timers = new Map<number, TimerEntry>();
	private readonly insertionOrder: number[] = [];

	setTimeout(callback: () => void, ms: number): number {
		const id = this.nextId++;
		this.timers.set(id, { callback, ms });
		this.insertionOrder.push(id);
		return id;
	}

	clearTimeout(timer: unknown): void {
		if (typeof timer !== "number") return;
		this.timers.delete(timer);
	}

	fireAll(): void {
		const pending = [...this.insertionOrder];
		this.insertionOrder.length = 0;
		for (const id of pending) {
			const entry = this.timers.get(id);
			if (!entry) continue;
			this.timers.delete(id);
			entry.callback();
		}
	}

	fireByDelay(ms: number): void {
		const pending = [...this.insertionOrder].filter((id) => this.timers.get(id)?.ms === ms);
		for (const id of pending) {
			const entry = this.timers.get(id);
			if (entry) {
				this.timers.delete(id);
				entry.callback();
			}
		}
	}

	get size(): number {
		return this.timers.size;
	}
}
