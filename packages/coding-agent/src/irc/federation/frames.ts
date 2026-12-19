import type { Socket } from "node:net";
import { MAX_PAIRING_FRAME_BYTES, parseStrictJson } from "./protocol";

/** Newline-delimited, bounded JSON frames over a stream. */
export class FrameChannel {
	readonly #socket: Socket;
	#buffer = Buffer.alloc(0);
	#frames: unknown[] = [];
	#waiters: Array<{ resolve: (value: unknown) => void; reject: (error: Error) => void }> = [];
	#failure: Error | undefined;
	#closed = false;

	constructor(socket: Socket) {
		this.#socket = socket;
		socket.on("data", (chunk: Buffer) => this.#onData(chunk));
		socket.on("error", error => this.#fail(error));
		socket.on("close", () => {
			this.#closed = true;
			if (this.#buffer.length > 0) this.#fail(new Error("Connection closed mid-frame"));
			this.#drain();
		});
	}

	get closed(): boolean {
		return this.#closed;
	}

	async read(): Promise<unknown> {
		if (this.#frames.length > 0) return this.#frames.shift();
		if (this.#failure) throw this.#failure;
		if (this.#closed) throw new Error("Connection closed");
		const waiter = Promise.withResolvers<unknown>();
		this.#waiters.push(waiter);
		return waiter.promise;
	}

	write(value: unknown): void {
		if (this.#closed || this.#failure) throw new Error("Connection is not writable");
		const encoded = Buffer.from(`${JSON.stringify(value)}\n`);
		if (encoded.length > MAX_PAIRING_FRAME_BYTES) throw new Error("Frame exceeds the federation limit");
		this.#socket.write(encoded);
	}

	end(): void {
		this.#socket.end();
	}

	destroy(): void {
		this.#socket.destroy();
	}

	#onData(chunk: Buffer): void {
		this.#buffer = Buffer.concat([this.#buffer, chunk]);
		if (this.#buffer.length > MAX_PAIRING_FRAME_BYTES) {
			this.#fail(new Error("Frame exceeds the federation limit"));
			this.#socket.destroy();
			return;
		}
		for (;;) {
			const newline = this.#buffer.indexOf(0x0a);
			if (newline < 0) return;
			const line = this.#buffer.subarray(0, newline);
			this.#buffer = this.#buffer.subarray(newline + 1);
			if (line.length === 0) continue;
			try {
				this.#frames.push(parseStrictJson(line.toString("utf8")));
			} catch (error) {
				this.#fail(error instanceof Error ? error : new Error(String(error)));
				this.#socket.destroy();
				return;
			}
			this.#drain();
		}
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
			else if (this.#closed) waiter.reject(new Error("Connection closed"));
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
