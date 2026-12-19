import type { RemoteInfo, Socket as UdpSocket } from "node:dgram";
import { Duplex } from "node:stream";

const MAGIC_0 = 0x4f; // 'O'
const MAGIC_1 = 0x46; // 'F'
const HEADER_BYTES = 17;
/** Stays safely under standard 1500-byte Ethernet/VPN MTU to avoid IP fragmentation. */
export const UDP_MAX_PAYLOAD_BYTES = 1200;

const PKT_SYN = 1;
const PKT_SYNACK = 2;
const PKT_DATA = 3;
const PKT_ACK = 4;
const PKT_FIN = 5;
const PKT_KEEPALIVE = 6;

const MAX_IN_FLIGHT = 64;
const RETRANSMIT_TICK_MS = 40;
const RETRANSMIT_INTERVAL_MS = 120;
const MAX_RETRIES = 30;
const KEEPALIVE_INTERVAL_MS = 5_000;
const DEFAULT_IDLE_TIMEOUT_MS = 25_000;

interface DecodedPacket {
	type: number;
	sessionTag: number;
	seq: number;
	ack: number;
	payload: Buffer;
}

interface InFlightPacket {
	packet: Buffer;
	sentAt: number;
	retries: number;
}

function encodePacket(type: number, sessionTag: number, seq: number, ack: number, payload?: Buffer): Buffer {
	const len = payload?.length ?? 0;
	if (len > UDP_MAX_PAYLOAD_BYTES) {
		throw new Error(`UDP packet payload exceeds ${UDP_MAX_PAYLOAD_BYTES} bytes`);
	}
	const buf = Buffer.allocUnsafe(HEADER_BYTES + len);
	buf[0] = MAGIC_0;
	buf[1] = MAGIC_1;
	buf[2] = type;
	buf.writeUInt32BE(sessionTag >>> 0, 3);
	buf.writeUInt32BE(seq >>> 0, 7);
	buf.writeUInt32BE(ack >>> 0, 11);
	buf.writeUInt16BE(len, 15);
	if (payload && len > 0) payload.copy(buf, HEADER_BYTES);
	return buf;
}

function decodePacket(buffer: Buffer): DecodedPacket | undefined {
	if (buffer.length < HEADER_BYTES) return undefined;
	if (buffer[0] !== MAGIC_0 || buffer[1] !== MAGIC_1) return undefined;
	const type = buffer[2];
	const sessionTag = buffer.readUInt32BE(3);
	const seq = buffer.readUInt32BE(7);
	const ack = buffer.readUInt32BE(11);
	const len = buffer.readUInt16BE(15);
	if (HEADER_BYTES + len > buffer.length) return undefined;
	return {
		type,
		sessionTag,
		seq,
		ack,
		payload: len > 0 ? Buffer.from(buffer.subarray(HEADER_BYTES, HEADER_BYTES + len)) : Buffer.alloc(0),
	};
}

/** Derive a deterministic 32-bit session tag from a rendezvous sessionId. */
export function sessionTagFromId(sessionId: string): number {
	let hash = 2166136261;
	for (let index = 0; index < sessionId.length; index++) {
		hash ^= sessionId.charCodeAt(index);
		hash = Math.imul(hash, 16777619);
	}
	return hash >>> 0 || 1;
}

export interface UdpReliableStreamOptions {
	socket: UdpSocket;
	remoteHost: string;
	remotePort: number;
	sessionTag: number;
	/** Close the underlying UDP socket when this stream finishes/destroys. Default true. */
	ownSocket?: boolean;
	idleTimeoutMs?: number;
}

/**
 * Reliable, ordered byte-stream Duplex over a hole-punched UDP socket.
 *
 * Designed specifically to carry pinned mTLS handshakes and federation frames
 * through NAT pinholes with zero external dependencies.
 */
export class UdpReliableStream extends Duplex {
	readonly #socket: UdpSocket;
	#remoteHost: string;
	#remotePort: number;
	readonly #sessionTag: number;
	readonly #ownSocket: boolean;
	readonly #idleTimeoutMs: number;

	#nextSendSeq = 1;
	#nextRecvSeq = 1;
	#inFlight = new Map<number, InFlightPacket>();
	#recvBuffer = new Map<number, Buffer>();
	#pendingWrite: (() => void) | undefined;
	#pendingFinal: ((error?: Error | null) => void) | undefined;
	#finReceived = false;
	#closed = false;
	#lastRecvAt = Date.now();
	#retransmitTimer: NodeJS.Timeout;
	#keepaliveTimer: NodeJS.Timeout;
	#onMessage: (message: Buffer, rinfo: RemoteInfo) => void;
	#onError: (error: Error) => void;

	constructor(options: UdpReliableStreamOptions) {
		super();
		this.#socket = options.socket;
		this.#remoteHost = options.remoteHost;
		this.#remotePort = options.remotePort;
		this.#sessionTag = options.sessionTag >>> 0;
		this.#ownSocket = options.ownSocket ?? true;
		this.#idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;

		this.#onMessage = (message, rinfo) => this.#handleDatagram(message, rinfo);
		this.#onError = error => this.destroy(error);
		this.#socket.on("message", this.#onMessage);
		this.#socket.on("error", this.#onError);

		this.#retransmitTimer = setInterval(() => this.#tickRetransmit(), RETRANSMIT_TICK_MS);
		this.#retransmitTimer.unref();
		this.#keepaliveTimer = setInterval(() => this.#sendKeepalive(), KEEPALIVE_INTERVAL_MS);
		this.#keepaliveTimer.unref();
	}

	get remoteAddress(): string {
		return this.#remoteHost;
	}

	get remotePort(): number {
		return this.#remotePort;
	}

	/** Compatibility no-ops for TLS/Socket consumers. */
	setNoDelay(): this {
		return this;
	}

	setKeepAlive(): this {
		return this;
	}

	ref(): this {
		this.#socket.ref();
		return this;
	}

	unref(): this {
		this.#socket.unref();
		return this;
	}

	override _read(): void {
		// Data is pushed immediately as contiguous UDP packets arrive.
	}

	override _write(chunk: Buffer | string, encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
		if (this.#closed) {
			callback(new Error("UDP reliable stream is closed"));
			return;
		}
		const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding);
		let offset = 0;

		const pump = (): void => {
			if (this.#closed) {
				callback(new Error("UDP reliable stream closed during write"));
				return;
			}
			while (offset < data.length) {
				if (this.#inFlight.size >= MAX_IN_FLIGHT) {
					this.#pendingWrite = pump;
					return;
				}
				const end = Math.min(offset + UDP_MAX_PAYLOAD_BYTES, data.length);
				const slice = data.subarray(offset, end);
				offset = end;
				const seq = this.#nextSendSeq++;
				const packet = encodePacket(PKT_DATA, this.#sessionTag, seq, this.#nextRecvSeq - 1, slice);
				this.#inFlight.set(seq, { packet, sentAt: Date.now(), retries: 0 });
				this.#sendRaw(packet);
			}
			callback();
		};
		pump();
	}

	override _final(callback: (error?: Error | null) => void): void {
		if (this.#closed) {
			callback();
			return;
		}
		const sendFin = (): void => {
			if (this.#closed) {
				callback();
				return;
			}
			const fin = encodePacket(PKT_FIN, this.#sessionTag, this.#nextSendSeq, this.#nextRecvSeq - 1);
			this.#sendRaw(fin);
			setTimeout(() => {
				if (!this.#closed) this.#sendRaw(fin);
			}, 25).unref();
			callback();
		};

		if (this.#inFlight.size === 0) {
			sendFin();
			return;
		}
		const flushTimer = setTimeout(() => {
			if (this.#pendingFinal) {
				this.#pendingFinal = undefined;
				sendFin();
			}
		}, 2_000);
		flushTimer.unref();
		this.#pendingFinal = error => {
			clearTimeout(flushTimer);
			if (error) callback(error);
			else sendFin();
		};
	}

	override _destroy(error: Error | null, callback: (error?: Error | null) => void): void {
		if (!this.#closed) {
			this.#closed = true;
			clearInterval(this.#retransmitTimer);
			clearInterval(this.#keepaliveTimer);
			this.#socket.off("message", this.#onMessage);
			this.#socket.off("error", this.#onError);
			this.#inFlight.clear();
			this.#recvBuffer.clear();
			const writeCb = this.#pendingWrite;
			this.#pendingWrite = undefined;
			if (writeCb) writeCb();
			const finalCb = this.#pendingFinal;
			this.#pendingFinal = undefined;
			if (finalCb) finalCb(error);
			if (this.#ownSocket) {
				try {
					this.#socket.close();
				} catch {
					// Ignore already-closed socket.
				}
			}
		}
		callback(error);
	}

	#sendRaw(packet: Buffer): void {
		if (this.#closed) return;
		try {
			this.#socket.send(packet, this.#remotePort, this.#remoteHost);
		} catch {
			// Ignore transient send error; retransmit loop handles recovery or failure.
		}
	}

	#sendAck(): void {
		this.#sendRaw(encodePacket(PKT_ACK, this.#sessionTag, 0, this.#nextRecvSeq - 1));
	}

	#sendKeepalive(): void {
		if (this.#closed) return;
		if (Date.now() - this.#lastRecvAt > this.#idleTimeoutMs) {
			this.destroy(new Error("UDP hole-punched stream timed out"));
			return;
		}
		this.#sendRaw(encodePacket(PKT_KEEPALIVE, this.#sessionTag, 0, this.#nextRecvSeq - 1));
	}

	#tickRetransmit(): void {
		if (this.#closed) return;
		const now = Date.now();
		for (const [seq, entry] of this.#inFlight) {
			if (now - entry.sentAt < RETRANSMIT_INTERVAL_MS) continue;
			if (entry.retries >= MAX_RETRIES) {
				this.destroy(new Error(`UDP reliable stream retransmit limit exceeded at seq ${seq}`));
				return;
			}
			entry.retries++;
			entry.sentAt = now;
			this.#sendRaw(entry.packet);
		}
	}

	#processAck(ack: number): void {
		if (ack <= 0) return;
		for (const seq of this.#inFlight.keys()) {
			if (seq <= ack) this.#inFlight.delete(seq);
		}
		if (this.#pendingWrite && this.#inFlight.size < MAX_IN_FLIGHT) {
			const next = this.#pendingWrite;
			this.#pendingWrite = undefined;
			next();
		}
		if (this.#pendingFinal && this.#inFlight.size === 0) {
			const done = this.#pendingFinal;
			this.#pendingFinal = undefined;
			done();
		}
	}

	#handleDatagram(message: Buffer, rinfo: RemoteInfo): void {
		if (this.#closed) return;
		const decoded = decodePacket(message);
		if (!decoded || decoded.sessionTag !== this.#sessionTag) return;

		this.#lastRecvAt = Date.now();
		// Update remote peer address if NAT remapped the source port.
		this.#remoteHost = rinfo.address;
		this.#remotePort = rinfo.port;

		this.#processAck(decoded.ack);

		switch (decoded.type) {
			case PKT_SYN: {
				// Peer's punch loop may still be awaiting our SYNACK; answer it immediately.
				this.#sendRaw(encodePacket(PKT_SYNACK, this.#sessionTag, 0, this.#nextRecvSeq - 1));
				return;
			}
			case PKT_SYNACK:
			case PKT_ACK:
			case PKT_KEEPALIVE:
				return;
			case PKT_DATA: {
				if (decoded.seq >= this.#nextRecvSeq) {
					if (!this.#recvBuffer.has(decoded.seq) && this.#recvBuffer.size < MAX_IN_FLIGHT * 4) {
						this.#recvBuffer.set(decoded.seq, decoded.payload);
					}
					while (this.#recvBuffer.has(this.#nextRecvSeq)) {
						const chunk = this.#recvBuffer.get(this.#nextRecvSeq)!;
						this.#recvBuffer.delete(this.#nextRecvSeq);
						this.#nextRecvSeq++;
						if (chunk.length > 0 && !this.#finReceived) {
							this.push(chunk);
						}
					}
				}
				this.#sendAck();
				return;
			}
			case PKT_FIN: {
				this.#sendAck();
				if (!this.#finReceived) {
					this.#finReceived = true;
					this.push(null);
				}
				return;
			}
		}
	}
}

export interface HolePunchOptions {
	socket: UdpSocket;
	remoteHost: string;
	remotePort: number;
	sessionTag: number;
	timeoutMs?: number;
	punchIntervalMs?: number;
	ownSocket?: boolean;
	idleTimeoutMs?: number;
}

/**
 * Perform simultaneous UDP NAT hole-punching against `(remoteHost, remotePort)`
 * and return a reliable ordered {@link UdpReliableStream} once mutual connectivity opens.
 */
export async function performUdpHolePunch(options: HolePunchOptions): Promise<UdpReliableStream> {
	const timeoutMs = options.timeoutMs ?? 4_000;
	const punchIntervalMs = options.punchIntervalMs ?? 80;
	const sessionTag = options.sessionTag >>> 0;
	const ownSocket = options.ownSocket ?? true;
	const syn = encodePacket(PKT_SYN, sessionTag, 0, 0);
	const synAck = encodePacket(PKT_SYNACK, sessionTag, 0, 0);

	const deferred = Promise.withResolvers<UdpReliableStream>();
	let settled = false;

	const sendPacket = (packet: Buffer, host: string, port: number): void => {
		try {
			options.socket.send(packet, port, host);
		} catch {
			// Ignore transient send error during punching.
		}
	};

	const onMessage = (message: Buffer, rinfo: RemoteInfo): void => {
		if (settled) return;
		const decoded = decodePacket(message);
		if (!decoded || decoded.sessionTag !== sessionTag) return;
		if (decoded.type !== PKT_SYN && decoded.type !== PKT_SYNACK && decoded.type !== PKT_DATA) return;

		settled = true;
		cleanup();
		// Confirm pinhole opening to the peer (twice for packet-loss resilience).
		sendPacket(synAck, rinfo.address, rinfo.port);
		setTimeout(() => sendPacket(synAck, rinfo.address, rinfo.port), 25).unref();

		const stream = new UdpReliableStream({
			socket: options.socket,
			remoteHost: rinfo.address,
			remotePort: rinfo.port,
			sessionTag,
			ownSocket,
			idleTimeoutMs: options.idleTimeoutMs,
		});
		// If the peer already started sending DATA before we saw SYNACK, feed it right in.
		if (decoded.type === PKT_DATA) {
			options.socket.emit("message", message, rinfo);
		}
		deferred.resolve(stream);
	};

	const onError = (error: Error): void => {
		if (settled) return;
		settled = true;
		cleanup();
		if (ownSocket) {
			try {
				options.socket.close();
			} catch {
				// Ignore.
			}
		}
		deferred.reject(error);
	};

	const punchTimer = setInterval(() => {
		sendPacket(syn, options.remoteHost, options.remotePort);
	}, punchIntervalMs);
	punchTimer.unref();

	const deadlineTimer = setTimeout(() => {
		if (settled) return;
		settled = true;
		cleanup();
		if (ownSocket) {
			try {
				options.socket.close();
			} catch {
				// Ignore.
			}
		}
		deferred.reject(
			new Error(`UDP hole-punch to ${options.remoteHost}:${options.remotePort} timed out after ${timeoutMs}ms`),
		);
	}, timeoutMs);
	deadlineTimer.unref();

	const cleanup = (): void => {
		clearInterval(punchTimer);
		clearTimeout(deadlineTimer);
		options.socket.off("message", onMessage);
		options.socket.off("error", onError);
	};

	options.socket.on("message", onMessage);
	options.socket.once("error", onError);
	sendPacket(syn, options.remoteHost, options.remotePort);

	return deferred.promise;
}
