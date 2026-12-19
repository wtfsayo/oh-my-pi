/** Wakes one remote peer may cause here per {@link WAKE_WINDOW_MS}; beyond it, sends are refused. */
export const WAKE_BUDGET = 20;
export const WAKE_WINDOW_MS = 10 * 60_000;

/**
 * Per-peer wake budget. Bounds how long two peers can keep waking each other
 * unattended: ping-pong between models stops at the budget instead of running
 * forever. A person typing here attends the conversations this instance took
 * part in, so those peers' budgets start over.
 */
export class WakeBudget<Peer = number> {
	readonly #wakes = new Map<Peer, number[]>();
	/** When this instance last messaged each peer. */
	readonly #sentTo = new Map<Peer, number>();

	/** Count one message from `peer`; false once its budget for the window is spent. */
	spend(peer: Peer, now = Date.now()): boolean {
		const recent = (this.#wakes.get(peer) ?? []).filter(at => now - at < WAKE_WINDOW_MS);
		if (recent.length >= WAKE_BUDGET) {
			this.#wakes.set(peer, recent);
			return false;
		}
		recent.push(now);
		this.#wakes.set(peer, recent);
		return true;
	}

	/** Record a message from this instance to `peer`. */
	sent(peer: Peer, now = Date.now()): void {
		this.#sentTo.set(peer, now);
	}

	/**
	 * User input arrived here: reset the budgets of peers this instance messaged
	 * within the window. A peer it never answered keeps its count.
	 */
	attended(now = Date.now()): void {
		for (const [peer, at] of this.#sentTo) {
			if (now - at < WAKE_WINDOW_MS) this.#wakes.delete(peer);
			else this.#sentTo.delete(peer);
		}
	}
}
