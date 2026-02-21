/**
 * Rate Limit Store — Sliding Window, In-Memory
 *
 * Stores request timestamps per key with window context.
 * Entry shape: { timestamps: number[], windowMs: number }
 *
 * Key namespaces:
 *   ip:<ip>         — per-IP counter
 *   id:<identifier> — per-username/email counter
 *   uid:<userId>    — per-authenticated-user counter
 */

class RateLimitStore {
    constructor() {
        this.store = new Map();
        // Periodic cleanup — runs every 60s, removes expired keys
        this.cleanupInterval = setInterval(() => this.cleanup(), 60_000);
        // Allow Node to exit without waiting for this interval
        if (this.cleanupInterval.unref) this.cleanupInterval.unref();
    }

    /**
     * Check and record a request against a rate limit key.
     *
     * Flow:
     *   1. Load existing entry (timestamps + windowMs)
     *   2. Prune timestamps older than window
     *   3. Persist pruned list immediately (prevents stale data on rejection)
     *   4. If pruned.length >= limit → reject, return retryAfter
     *   5. Push new timestamp, persist, allow
     *
     * NOTE: Does NOT push timestamp when already saturated.
     * Pushing on rejection would extend the attacker's own lockout indefinitely.
     *
     * @returns {{ allowed: boolean, retryAfter: number }} retryAfter in ms
     */
    check(key, limit, windowMs) {
        const now = Date.now();
        const entry = this.store.get(key);
        const existing = entry ? entry.timestamps : [];

        // Prune expired timestamps
        const pruned = existing.filter(t => now - t < windowMs);

        // Persist pruned list BEFORE evaluating limit
        // Ensures cleanup sees current state even on rejection
        this.store.set(key, { timestamps: pruned, windowMs });

        if (pruned.length >= limit) {
            // retryAfter = time until oldest timestamp falls outside the window
            const retryAfter = windowMs - (now - pruned[0]);
            return { allowed: false, retryAfter };
        }

        // Allow — record this request
        pruned.push(now);
        this.store.set(key, { timestamps: pruned, windowMs });
        return { allowed: true, retryAfter: 0 };
    }

    /**
     * Remove keys whose timestamps are all expired.
     * Uses per-key windowMs — no hardcoded duration.
     */
    cleanup() {
        const now = Date.now();
        for (const [key, { timestamps, windowMs }] of this.store.entries()) {
            const alive = timestamps.filter(t => now - t < windowMs);
            if (alive.length === 0) {
                this.store.delete(key);
            } else {
                this.store.set(key, { timestamps: alive, windowMs });
            }
        }
    }
}

// Singleton — shared across all middleware instances
module.exports = new RateLimitStore();
