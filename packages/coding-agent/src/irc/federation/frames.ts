import type { Socket } from "node:net";
import { MAX_PAIRING_FRAME_BYTES, parseStrictJson } from "./protocol";

/** Parsed frames held while nobody is reading; a peer that pipelines past this is cut off. */
export const MAX_QUEUED_FRAMES = 8;
const CLOSE_GRACE_MS = 1_000;

export interface FrameChannelOptions {
	maxQueuedFrames?: number;
	/** After `end()`, how long the peer has to close before the socket is destroyed. */
	closeGraceMs?: number;
}

/** Newline-delimited, bounded JSON frames over a stream. */
export class FrameChannel {
	readonly #socket: Socket;
	readonly #maxQueuedFrames: number;
	readonly #closeGraceMs: number;
	#buffer: Buffer = Buffer.alloc(0);
	#frames: unknown[] = [];
	#waiters: Array<{ resolve: (value: unknown) => void; reject: (error: Error) => void }> = [];
	#failure: Error | undefined;
	#closed = false;
	#closing = false;
	#discardedBytes = 0;
	#closeTimer: NodeJS.Timeout | undefined;

	constructor(socket: Socket, options: FrameChannelOptions = {}) {
		this.#socket = socket;
		this.#maxQueuedFrames = options.maxQueuedFrames ?? MAX_QUEUED_FRAMES;
		this.#closeGraceMs = options.closeGraceMs ?? CLOSE_GRACE_MS;
		socket.on("data", (chunk: Buffer) => this.#onData(chunk));
		socket.on("error", error => this.#fail(error));
		socket.resume();
		socket.on("close", () => {
			this.#closed = true;
			clearTimeout(this.#closeTimer);
			if (this.#buffer.length > 0) this.#fail(new Error("Connection closed mid-frame"));
			this.#buffer = Buffer.alloc(0);
			this.#drain();
		});
	}

	get closed(): boolean {
		return this.#closed;
	}

	async read(): Promise<unknown> {
		if (this.#frames.length > 0) return this.#frames.shift();
		if (this.#failure) throw this.#failure;
		if (this.#closed || this.#closing) throw new Error("Connection closed");
		const waiter = Promise.withResolvers<unknown>();
		this.#waiters.push(waiter);
		return waiter.promise;
	}

	write(value: unknown): void {
		if (this.#closed || this.#closing || this.#failure) throw new Error("Connection is not writable");
		const encoded = Buffer.from(`${JSON.stringify(value)}\n`);
		if (encoded.length > MAX_PAIRING_FRAME_BYTES) throw new Error("Frame exceeds the federation limit");
		this.#socket.write(encoded);
	}

	/**
	 * Half-close and stop reading. A peer that never closes its side is destroyed
	 * after the grace period, so a hostile half-open socket cannot linger.
	 */
	end(): void {
		if (this.#closing || this.#closed) return;
		this.#closing = true;
		this.#buffer = Buffer.alloc(0);
		this.#frames.length = 0;
		this.#socket.end();
		this.#closeTimer = setTimeout(() => this.#socket.destroy(), this.#closeGraceMs);
		this.#closeTimer.unref();
		this.#drain();
	}

	destroy(): void {
		clearTimeout(this.#closeTimer);
		this.#buffer = Buffer.alloc(0);
		this.#frames.length = 0;
		this.#socket.destroy();
	}

	#onData(chunk: Buffer): void {
		if (this.#closed || this.#failure) return;
		if (this.#closing) {
			this.#discardedBytes += chunk.length;
			if (this.#discardedBytes > MAX_PAIRING_FRAME_BYTES) this.destroy();
			return;
		}
		this.#buffer = this.#buffer.length === 0 ? chunk : Buffer.concat([this.#buffer, chunk]);
		for (;;) {
			const newline = this.#buffer.indexOf(0x0a);
			if (newline < 0) break;
			if (newline >= MAX_PAIRING_FRAME_BYTES) {
				this.#abort(new Error("Frame exceeds the federation limit"));
				return;
			}
			const line = this.#buffer.subarray(0, newline);
			this.#buffer = this.#buffer.subarray(newline + 1);
			if (line.length === 0) continue;
			if (this.#waiters.length === 0 && this.#frames.length >= this.#maxQueuedFrames) {
				this.#abort(new Error("Frame queue limit exceeded"));
				return;
			}
			try {
				this.#frames.push(parseStrictJson(line.toString("utf8")));
			} catch (error) {
				this.#abort(error instanceof Error ? error : new Error(String(error)));
				return;
			}
			this.#drain();
		}
		if (this.#buffer.length >= MAX_PAIRING_FRAME_BYTES) this.#abort(new Error("Frame exceeds the federation limit"));
	}

	/** Fail fatally: drop everything buffered so readers see the error at once. */
	#abort(error: Error): void {
		this.destroy();
		this.#fail(error);
	}

	#fail(error: Error): void {
		if (!this.#failure) this.#failure = error;
		this.#drain();
	}

	#drain(): void {
		while (this.#waiters.length > 0) {
			const waiter = this.#waiters.shift()!;
			if (this.#frames.length > 0) waiter.resolve(this.#frames.shift());
			else if (this.#failure) waiter.reject(this.#failure);
			else if (this.#closed || this.#closing) waiter.reject(new Error("Connection closed"));
			else {
				this.#waiters.unshift(waiter);
				return;
			}
		}
	}
}

export async function readOneFrame(socket: Socket): Promise<unknown> {
	const channel = new FrameChannel(socket);
	try {
		return await channel.read();
	} finally {
		channel.destroy();
	}
}
