import { createSocket as createUdpSocket, type Socket as UdpSocket } from "node:dgram";
import {
	connect as connectTcp,
	createServer as createTcpServer,
	type AddressInfo,
	type Server,
	type Socket,
} from "node:net";
import * as os from "node:os";
import type { Duplex } from "node:stream";
import { signEnvelope, verifyEnvelope, type IdentityMaterial } from "./identity";
import {
	DOMAINS,
	expectSafeText,
	formatEndpoint,
	isRecord,
	isWildcardHost,
	parseEndpoint,
	parseStrictJson,
	randomBase64Url,
} from "./protocol";
import { buildStunBindingSuccessResponse, discoverStunEndpoint, parseStunBindingRequest } from "./stun";
import { performUdpHolePunch, sessionTagFromId } from "./udp-stream";

export const DEFAULT_RELAY_PORT = 44_280;

const MAX_CONTROL_LINE_BYTES = 16 * 1024;
const MAX_REGISTERED_PEERS = 256;
const MAX_PENDING_SPLICES = 128;
const SPLICE_BIND_TIMEOUT_MS = 15_000;
const REGISTER_CLOCK_SKEW_MS = 60_000;
const DEFAULT_CONNECT_TIMEOUT_MS = 8_000;
const DEFAULT_HOLE_PUNCH_TIMEOUT_MS = 3_500;

export type RelayTunnelKind = "federation" | "pairing";
export type RelayTransportMode = "holepunch" | "relay";

export interface RelayPeerRecord {
	machineUuid: string;
	displayName: string;
	listenEndpoint?: string;
	seenAt: number;
}

interface RegisteredPeer {
	machineUuid: string;
	displayName: string;
	envelopePublicKey: string;
	listenEndpoint?: string;
	socket: Socket;
	seenAt: number;
}

interface PendingSplice {
	sessionId: string;
	initiatorMachineUuid: string;
	targetMachineUuid: string;
	kindMode: RelayTunnelKind;
	initiatorSocket?: Socket;
	responderSocket?: Socket;
	timer: NodeJS.Timeout;
}

export interface FederationRelayServerOptions {
	/** TCP bind address (`host:port`). Default `127.0.0.1:44280`. */
	bindEndpoint?: string;
	/** Start a built-in RFC 5389 UDP STUN reflector alongside the relay. Default true. */
	enableStunReflector?: boolean;
	/** Optional UDP STUN bind port; defaults to the TCP server's bound port (or 0 if omitted). */
	stunPort?: number;
	/** Passive test/audit observer for relayed opaque bytes. */
	onRelayedBytes?: (chunk: Buffer, direction: "i2r" | "r2i") => void;
}

function writeJsonLine(socket: Socket, value: unknown): void {
	if (!socket.destroyed && socket.writable) {
		socket.write(`${JSON.stringify(value)}\n`);
	}
}

/**
 * Read a single LF-delimited JSON object from `socket`, unshifting any trailing bytes
 * back onto the socket so a subsequent TLS handshake or protocol stream loses zero bytes.
 */
async function readJsonLinePreservingRemainder(
	socket: Socket,
	timeoutMs: number,
	maxBytes = MAX_CONTROL_LINE_BYTES,
): Promise<Record<string, unknown>> {
	const deferred = Promise.withResolvers<Record<string, unknown>>();
	let buffer: Buffer = Buffer.alloc(0);

	const cleanup = (): void => {
		clearTimeout(timer);
		socket.off("data", onData);
		socket.off("error", onError);
		socket.off("close", onClose);
		socket.off("end", onEnd);
	};

	const onError = (error: Error): void => {
		cleanup();
		deferred.reject(error);
	};
	const onClose = (): void => {
		cleanup();
		deferred.reject(new Error("Relay socket closed before control line completed"));
	};
	const onEnd = (): void => {
		cleanup();
		deferred.reject(new Error("Relay socket ended before control line completed"));
	};

	const onData = (chunk: Buffer): void => {
		buffer = buffer.length === 0 ? chunk : Buffer.concat([buffer, chunk]);
		const newlineIndex = buffer.indexOf(0x0a);
		if (newlineIndex === -1) {
			if (buffer.length > maxBytes) {
				cleanup();
				deferred.reject(new Error("Relay control line exceeds byte limit"));
			}
			return;
		}
		if (newlineIndex > maxBytes) {
			cleanup();
			deferred.reject(new Error("Relay control line exceeds byte limit"));
			return;
		}
		const line = buffer.subarray(0, newlineIndex).toString("utf8").replace(/\r$/, "");
		const remainder = buffer.subarray(newlineIndex + 1);
		cleanup();
		socket.pause();
		if (remainder.length > 0) {
			socket.unshift(remainder);
		}
		try {
			const parsed = parseStrictJson(line);
			if (!isRecord(parsed)) {
				deferred.reject(new Error("Relay control frame must be a JSON object"));
				return;
			}
			deferred.resolve(parsed);
		} catch (error) {
			deferred.reject(error instanceof Error ? error : new Error(String(error)));
		}
	};

	const timer = setTimeout(() => {
		cleanup();
		deferred.reject(new Error(`Relay control frame timed out after ${timeoutMs}ms`));
	}, timeoutMs);
	timer.unref();

	socket.on("data", onData);
	socket.once("error", onError);
	socket.once("close", onClose);
	socket.once("end", onEnd);
	socket.resume();

	return deferred.promise;
}

function attachLineReader(
	socket: Socket,
	onMessage: (message: Record<string, unknown>) => void,
	onError: (error: Error) => void,
): () => void {
	let buffer = "";
	const onData = (chunk: Buffer): void => {
		buffer += chunk.toString("utf8");
		if (Buffer.byteLength(buffer, "utf8") > MAX_CONTROL_LINE_BYTES * 2) {
			onError(new Error("Relay control buffer exceeded limit"));
			return;
		}
		for (;;) {
			const newline = buffer.indexOf("\n");
			if (newline === -1) break;
			const line = buffer.slice(0, newline).replace(/\r$/, "");
			buffer = buffer.slice(newline + 1);
			if (!line) continue;
			try {
				const parsed = parseStrictJson(line);
				if (!isRecord(parsed)) {
					onError(new Error("Relay control frame must be a JSON object"));
					return;
				}
				onMessage(parsed);
			} catch (error) {
				onError(error instanceof Error ? error : new Error(String(error)));
				return;
			}
		}
	};
	socket.on("data", onData);
	return () => {
		socket.off("data", onData);
	};
}

function expectUuid(value: unknown, field: string): string {
	if (typeof value !== "string" || !/^[A-Za-z0-9_-]{16,64}$/.test(value)) {
		throw new Error(`Invalid ${field}`);
	}
	return value;
}

function expectTunnelKind(value: unknown): RelayTunnelKind {
	if (value === "federation" || value === "pairing") return value;
	throw new Error("Invalid relay tunnel kind");
}

function detectLocalNonLoopbackIpv4(): string {
	const interfaces = os.networkInterfaces();
	for (const entries of Object.values(interfaces)) {
		if (!entries) continue;
		for (const entry of entries) {
			if (entry.family === "IPv4" && !entry.internal && !isWildcardHost(entry.address)) {
				return entry.address;
			}
		}
	}
	return "127.0.0.1";
}

/**
 * Zero-knowledge WAN rendezvous and byte-splice relay server for OMP federation.
 *
 * Security properties:
 * - Verifies Ed25519 signatures on peer registrations and relay binds so peers cannot hijack
 *   another machine's `machineUuid` slot or intercept another peer's splice session.
 * - Never terminates TLS and never sees plaintext: peers run their full pinned mTLS handshake
 *   and Ed25519-signed protocol frames directly inside the spliced or hole-punched tunnel.
 * - Optionally serves a built-in RFC 5389 UDP STUN reflector on the same host for NAT discovery.
 */
export class FederationRelayServer {
	readonly #options: FederationRelayServerOptions;
	#tcpServer: Server | undefined;
	#stunSocket: UdpSocket | undefined;
	#endpoint = "";
	#stunEndpoint: string | undefined;
	readonly #peers = new Map<string, RegisteredPeer>();
	readonly #pendingSplices = new Map<string, PendingSplice>();
	readonly #sockets = new Set<Socket>();

	constructor(options: FederationRelayServerOptions = {}) {
		this.#options = options;
	}

	get endpoint(): string {
		return this.#endpoint;
	}

	get stunEndpoint(): string | undefined {
		return this.#stunEndpoint;
	}

	listPeers(): RelayPeerRecord[] {
		return [...this.#peers.values()].map(peer => ({
			machineUuid: peer.machineUuid,
			displayName: peer.displayName,
			...(peer.listenEndpoint ? { listenEndpoint: peer.listenEndpoint } : {}),
			seenAt: peer.seenAt,
		}));
	}

	async start(): Promise<void> {
		const bind = parseEndpoint(this.#options.bindEndpoint ?? `127.0.0.1:${DEFAULT_RELAY_PORT}`, { allowZero: true });
		const server = createTcpServer(socket => {
			this.#sockets.add(socket);
			socket.once("close", () => this.#sockets.delete(socket));
			void this.#handleConnection(socket).catch(error => {
				const message = error instanceof Error ? error.message : String(error);
				writeJsonLine(socket, { kind: "error", message: message.slice(0, 256) });
				socket.end();
			});
		});

		await new Promise<void>((resolve, reject) => {
			server.once("error", reject);
			server.listen(bind.port, bind.host, () => {
				server.off("error", reject);
				resolve();
			});
		});
		const addr = server.address() as AddressInfo;
		this.#tcpServer = server;
		this.#endpoint = formatEndpoint({ host: addr.address, port: addr.port });

		if (this.#options.enableStunReflector !== false) {
			const stunSocket = createUdpSocket("udp4");
			const stunPort = this.#options.stunPort ?? addr.port;
			try {
				await new Promise<void>((resolve, reject) => {
					stunSocket.once("error", reject);
					stunSocket.bind(stunPort, bind.host, () => {
						stunSocket.off("error", reject);
						resolve();
					});
				});
				stunSocket.on("message", (packet, rinfo) => {
					const txId = parseStunBindingRequest(packet);
					if (!txId) return;
					try {
						const response = buildStunBindingSuccessResponse(txId, rinfo.address, rinfo.port);
						stunSocket.send(response, rinfo.port, rinfo.address);
					} catch {
						// Ignore malformed/unroutable STUN probes.
					}
				});
				const stunAddr = stunSocket.address();
				this.#stunSocket = stunSocket;
				this.#stunEndpoint = formatEndpoint({ host: stunAddr.address, port: stunAddr.port });
			} catch {
				try {
					stunSocket.close();
				} catch {
					// Ignore close error.
				}
			}
		}
	}

	async stop(): Promise<void> {
		for (const splice of this.#pendingSplices.values()) {
			clearTimeout(splice.timer);
			splice.initiatorSocket?.destroy();
			splice.responderSocket?.destroy();
		}
		this.#pendingSplices.clear();
		this.#peers.clear();
		for (const socket of this.#sockets) socket.destroy();
		this.#sockets.clear();
		if (this.#stunSocket) {
			try {
				this.#stunSocket.close();
			} catch {
				// Ignore.
			}
			this.#stunSocket = undefined;
		}
		if (this.#tcpServer) {
			const server = this.#tcpServer;
			this.#tcpServer = undefined;
			await new Promise<void>(resolve => {
				server.close(() => resolve());
				(server as Server & { closeAllConnections?: () => void }).closeAllConnections?.();
			});
		}
	}

	async #handleConnection(socket: Socket): Promise<void> {
		const first = await readJsonLinePreservingRemainder(socket, SPLICE_BIND_TIMEOUT_MS);
		if (first.kind === "register") {
			this.#handleControlRegistration(socket, first);
			return;
		}
		if (first.kind === "relay_bind") {
			this.#handleRelayBind(socket, first);
			return;
		}
		writeJsonLine(socket, { kind: "error", message: "Expected register or relay_bind frame" });
		socket.end();
	}

	#handleControlRegistration(socket: Socket, frame: Record<string, unknown>): void {
		const machineUuid = expectUuid(frame.machineUuid, "machineUuid");
		const displayName = expectSafeText(frame.displayName, "displayName", 128);
		const envelopePublicKey = expectSafeText(frame.envelopePublicKey, "envelopePublicKey", 128);
		const listenEndpoint =
			frame.listenEndpoint === undefined ? undefined : expectSafeText(frame.listenEndpoint, "listenEndpoint", 256);
		const sentAt = typeof frame.sentAt === "number" ? frame.sentAt : 0;
		const signature = expectSafeText(frame.signature, "signature", 128);
		const now = Date.now();
		if (Math.abs(now - sentAt) > REGISTER_CLOCK_SKEW_MS) {
			throw new Error("Relay registration timestamp outside allowed window");
		}
		const payload = {
			kind: "register",
			machineUuid,
			displayName,
			envelopePublicKey,
			...(listenEndpoint ? { listenEndpoint } : {}),
			sentAt,
		};
		if (!verifyEnvelope(envelopePublicKey, DOMAINS.relayRegister, payload, signature)) {
			throw new Error("Invalid relay registration signature");
		}
		const existing = this.#peers.get(machineUuid);
		if (existing && existing.envelopePublicKey !== envelopePublicKey) {
			throw new Error("Machine UUID is already registered under a different key");
		}
		if (!existing && this.#peers.size >= MAX_REGISTERED_PEERS) {
			throw new Error("Relay peer capacity reached");
		}
		if (existing && existing.socket !== socket) {
			existing.socket.destroy();
		}
		const peer: RegisteredPeer = {
			machineUuid,
			displayName,
			envelopePublicKey,
			...(listenEndpoint ? { listenEndpoint } : {}),
			socket,
			seenAt: now,
		};
		this.#peers.set(machineUuid, peer);
		writeJsonLine(socket, {
			kind: "registered",
			machineUuid,
			...(this.#stunEndpoint ? { stunEndpoint: this.#stunEndpoint } : {}),
		});

		const detach = attachLineReader(
			socket,
			message => {
				peer.seenAt = Date.now();
				this.#handleControlMessage(peer, message);
			},
			() => {
				socket.destroy();
			},
		);
		socket.once("close", () => {
			detach();
			if (this.#peers.get(machineUuid) === peer) {
				this.#peers.delete(machineUuid);
			}
		});
		socket.resume();
	}

	#handleControlMessage(peer: RegisteredPeer, message: Record<string, unknown>): void {
		switch (message.kind) {
			case "ping": {
				writeJsonLine(peer.socket, { kind: "pong", ts: Date.now() });
				return;
			}
			case "list_peers": {
				const requestId = typeof message.requestId === "string" ? message.requestId : undefined;
				const peers = this.listPeers().filter(entry => entry.machineUuid !== peer.machineUuid);
				writeJsonLine(peer.socket, {
					kind: "peers",
					...(requestId ? { requestId } : {}),
					peers,
				});
				return;
			}
			case "punch_request": {
				const sessionId = expectUuid(message.sessionId, "sessionId");
				const targetMachineUuid = expectUuid(message.targetMachineUuid, "targetMachineUuid");
				const endpoint = expectSafeText(message.endpoint, "endpoint", 256);
				parseEndpoint(endpoint);
				const kindMode = expectTunnelKind(message.kindMode);
				const target = this.#peers.get(targetMachineUuid);
				if (!target) {
					writeJsonLine(peer.socket, {
						kind: "punch_failed",
						sessionId,
						error: "Target peer is not connected to the relay",
					});
					return;
				}
				writeJsonLine(target.socket, {
					kind: "punch_offer",
					sessionId,
					fromMachineUuid: peer.machineUuid,
					endpoint,
					kindMode,
				});
				return;
			}
			case "punch_accept": {
				const sessionId = expectUuid(message.sessionId, "sessionId");
				const targetMachineUuid = expectUuid(message.targetMachineUuid, "targetMachineUuid");
				const endpoint = expectSafeText(message.endpoint, "endpoint", 256);
				parseEndpoint(endpoint);
				const target = this.#peers.get(targetMachineUuid);
				if (!target) return;
				writeJsonLine(target.socket, {
					kind: "punch_ready",
					sessionId,
					peerMachineUuid: peer.machineUuid,
					endpoint,
				});
				return;
			}
			case "punch_reject": {
				const sessionId = expectUuid(message.sessionId, "sessionId");
				const targetMachineUuid = expectUuid(message.targetMachineUuid, "targetMachineUuid");
				const target = this.#peers.get(targetMachineUuid);
				if (!target) return;
				writeJsonLine(target.socket, {
					kind: "punch_failed",
					sessionId,
					error: typeof message.error === "string" ? message.error.slice(0, 256) : "Peer rejected hole-punch",
				});
				return;
			}
			case "relay_open": {
				const sessionId = expectUuid(message.sessionId, "sessionId");
				const targetMachineUuid = expectUuid(message.targetMachineUuid, "targetMachineUuid");
				const kindMode = expectTunnelKind(message.kindMode);
				const target = this.#peers.get(targetMachineUuid);
				if (!target) {
					writeJsonLine(peer.socket, {
						kind: "relay_failed",
						sessionId,
						error: "Target peer is not connected to the relay",
					});
					return;
				}
				if (this.#pendingSplices.has(sessionId) || this.#pendingSplices.size >= MAX_PENDING_SPLICES) {
					writeJsonLine(peer.socket, {
						kind: "relay_failed",
						sessionId,
						error: "Relay splice capacity reached or duplicate session",
					});
					return;
				}
				const timer = setTimeout(() => {
					const pending = this.#pendingSplices.get(sessionId);
					if (!pending) return;
					this.#pendingSplices.delete(sessionId);
					pending.initiatorSocket?.destroy();
					pending.responderSocket?.destroy();
				}, SPLICE_BIND_TIMEOUT_MS);
				timer.unref();
				this.#pendingSplices.set(sessionId, {
					sessionId,
					initiatorMachineUuid: peer.machineUuid,
					targetMachineUuid,
					kindMode,
					timer,
				});
				writeJsonLine(target.socket, {
					kind: "relay_incoming",
					sessionId,
					fromMachineUuid: peer.machineUuid,
					kindMode,
				});
				return;
			}
		}
	}

	#handleRelayBind(socket: Socket, frame: Record<string, unknown>): void {
		const sessionId = expectUuid(frame.sessionId, "sessionId");
		const machineUuid = expectUuid(frame.machineUuid, "machineUuid");
		const role = frame.role;
		if (role !== "initiator" && role !== "responder") throw new Error("Invalid relay bind role");
		const sentAt = typeof frame.sentAt === "number" ? frame.sentAt : 0;
		const signature = expectSafeText(frame.signature, "signature", 128);
		if (Math.abs(Date.now() - sentAt) > REGISTER_CLOCK_SKEW_MS) {
			throw new Error("Relay bind timestamp outside allowed window");
		}
		const registered = this.#peers.get(machineUuid);
		const splice = this.#pendingSplices.get(sessionId);
		if (!registered || !splice) {
			throw new Error("Unknown relay splice session");
		}
		const expectedUuid = role === "initiator" ? splice.initiatorMachineUuid : splice.targetMachineUuid;
		if (machineUuid !== expectedUuid) {
			throw new Error("Relay bind machine mismatch");
		}
		const payload = { kind: "relay_bind", sessionId, machineUuid, role, sentAt };
		if (!verifyEnvelope(registered.envelopePublicKey, DOMAINS.relayBind, payload, signature)) {
			throw new Error("Invalid relay bind signature");
		}
		if (role === "initiator") {
			if (splice.initiatorSocket) throw new Error("Initiator already bound");
			splice.initiatorSocket = socket;
		} else {
			if (splice.responderSocket) throw new Error("Responder already bound");
			splice.responderSocket = socket;
		}

		socket.once("close", () => {
			if (this.#pendingSplices.get(sessionId) === splice) {
				clearTimeout(splice.timer);
				this.#pendingSplices.delete(sessionId);
				splice.initiatorSocket?.destroy();
				splice.responderSocket?.destroy();
			}
		});

		if (splice.initiatorSocket && splice.responderSocket) {
			clearTimeout(splice.timer);
			this.#pendingSplices.delete(sessionId);
			const initSocket = splice.initiatorSocket;
			const respSocket = splice.responderSocket;
			// Signal both peers that the opaque splice is live, then pipe raw bytes blindly.
			writeJsonLine(initSocket, { kind: "relay_bound", sessionId });
			writeJsonLine(respSocket, { kind: "relay_bound", sessionId });
			const observe = this.#options.onRelayedBytes;
			if (observe) {
				initSocket.on("data", chunk => observe(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk), "i2r"));
				respSocket.on("data", chunk => observe(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk), "r2i"));
			}
			initSocket.pipe(respSocket);
			respSocket.pipe(initSocket);
			const tearDown = (): void => {
				initSocket.destroy();
				respSocket.destroy();
			};
			initSocket.once("error", tearDown);
			respSocket.once("error", tearDown);
			initSocket.once("close", () => respSocket.destroy());
			respSocket.once("close", () => initSocket.destroy());
			initSocket.resume();
			respSocket.resume();
		}
	}
}

export interface FederationRelayClientOptions {
	relayEndpoint: string;
	identity: IdentityMaterial;
	/** Optional STUN servers (`host:port`). Falls back to relay's STUN reflector if present. */
	stunServers?: readonly string[];
	/** Disable UDP hole-punching and always use zero-knowledge byte relay. Default false. */
	disableHolePunch?: boolean;
	/** Optional override for local UDP bind host (e.g. `127.0.0.1` in loopback tests). */
	udpBindHost?: string;
	/** Optional custom UDP endpoint resolver for testing simulated NAT boxes. */
	resolveUdpEndpoint?: (socket: UdpSocket) => Promise<{ host: string; port: number }>;
	/** Called when a remote peer establishes an inbound hole-punched or relayed tunnel. */
	onIncomingTunnel?: (stream: Duplex, kind: RelayTunnelKind, transport: RelayTransportMode) => void;
	holePunchTimeoutMs?: number;
	connectTimeoutMs?: number;
}

/**
 * Client for {@link FederationRelayServer}: registers this machine's Ed25519 identity,
 * discovers other registered peers, coordinates simultaneous UDP NAT hole-punching, and
 * falls back to zero-knowledge byte-spliced relay tunnels.
 */
export class FederationRelayClient {
	readonly #options: FederationRelayClientOptions;
	#controlSocket: Socket | undefined;
	#detachLines: (() => void) | undefined;
	#connected = false;
	#stopped = false;
	#reconnectTimer: NodeJS.Timeout | undefined;
	#reconnectDelayMs = 500;
	#relayStunEndpoint: string | undefined;
	readonly #pendingListPeers = new Map<
		string,
		{ resolve: (peers: RelayPeerRecord[]) => void; reject: (error: Error) => void; timer: NodeJS.Timeout }
	>();
	readonly #pendingPunch = new Map<
		string,
		{ resolve: (endpoint: string) => void; reject: (error: Error) => void; timer: NodeJS.Timeout }
	>();
	#onIncomingTunnel?: (stream: Duplex, kind: RelayTunnelKind, transport: RelayTransportMode) => void;

	constructor(options: FederationRelayClientOptions) {
		this.#options = options;
		this.#onIncomingTunnel = options.onIncomingTunnel;
	}

	get connected(): boolean {
		return this.#connected;
	}

	get relayEndpoint(): string {
		return this.#options.relayEndpoint;
	}

	setIncomingTunnelHandler(
		handler: ((stream: Duplex, kind: RelayTunnelKind, transport: RelayTransportMode) => void) | undefined,
	): void {
		this.#onIncomingTunnel = handler;
	}

	async start(): Promise<void> {
		this.#stopped = false;
		await this.#connectOnce();
	}

	async stop(): Promise<void> {
		this.#stopped = true;
		if (this.#reconnectTimer) clearTimeout(this.#reconnectTimer);
		this.#reconnectTimer = undefined;
		this.#detachLines?.();
		this.#detachLines = undefined;
		this.#connected = false;
		this.#controlSocket?.destroy();
		this.#controlSocket = undefined;
		for (const pending of this.#pendingListPeers.values()) {
			clearTimeout(pending.timer);
			pending.reject(new Error("Relay client stopped"));
		}
		this.#pendingListPeers.clear();
		for (const pending of this.#pendingPunch.values()) {
			clearTimeout(pending.timer);
			pending.reject(new Error("Relay client stopped"));
		}
		this.#pendingPunch.clear();
	}

	async listPeers(timeoutMs = 3_000): Promise<RelayPeerRecord[]> {
		const socket = this.#controlSocket;
		if (!this.#connected || !socket) return [];
		const requestId = randomBase64Url(8);
		const deferred = Promise.withResolvers<RelayPeerRecord[]>();
		const timer = setTimeout(() => {
			this.#pendingListPeers.delete(requestId);
			deferred.reject(new Error("Relay peer listing timed out"));
		}, timeoutMs);
		timer.unref();
		this.#pendingListPeers.set(requestId, {
			resolve: deferred.resolve,
			reject: deferred.reject,
			timer,
		});
		writeJsonLine(socket, { kind: "list_peers", requestId });
		return deferred.promise;
	}

	/** Coordinate simultaneous UDP NAT hole-punching with `targetMachineUuid` via the rendezvous server. */
	async connectViaHolePunch(
		targetMachineUuid: string,
		kindMode: RelayTunnelKind = "federation",
		timeoutMs = this.#options.holePunchTimeoutMs ?? DEFAULT_HOLE_PUNCH_TIMEOUT_MS,
	): Promise<Duplex> {
		if (this.#options.disableHolePunch) {
			throw new Error("UDP hole-punching is disabled");
		}
		const socket = this.#controlSocket;
		if (!this.#connected || !socket) {
			throw new Error("Relay client is not connected");
		}
		const udpSocket = await this.#bindEphemeralUdp();
		try {
			const localEndpoint = await this.#discoverOwnUdpEndpoint(udpSocket);
			const sessionId = randomBase64Url(16);
			const peerEndpointPromise = new Promise<string>((resolve, reject) => {
				const timer = setTimeout(() => {
					this.#pendingPunch.delete(sessionId);
					reject(new Error("UDP hole-punch rendezvous timed out"));
				}, timeoutMs);
				timer.unref();
				this.#pendingPunch.set(sessionId, { resolve, reject, timer });
			});
			writeJsonLine(socket, {
				kind: "punch_request",
				sessionId,
				targetMachineUuid,
				endpoint: formatEndpoint(localEndpoint),
				kindMode,
			});
			const peerEndpoint = parseEndpoint(await peerEndpointPromise);
			return await performUdpHolePunch({
				socket: udpSocket,
				remoteHost: peerEndpoint.host,
				remotePort: peerEndpoint.port,
				sessionTag: sessionTagFromId(sessionId),
				timeoutMs,
				ownSocket: true,
			});
		} catch (error) {
			try {
				udpSocket.close();
			} catch {
				// Ignore.
			}
			throw error;
		}
	}

	/** Open a zero-knowledge byte-spliced TCP tunnel to `targetMachineUuid` via the relay server. */
	async connectViaRelay(
		targetMachineUuid: string,
		kindMode: RelayTunnelKind = "federation",
		timeoutMs = this.#options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS,
	): Promise<Socket> {
		const control = this.#controlSocket;
		if (!this.#connected || !control) {
			throw new Error("Relay client is not connected");
		}
		const sessionId = randomBase64Url(16);
		writeJsonLine(control, {
			kind: "relay_open",
			sessionId,
			targetMachineUuid,
			kindMode,
		});
		return this.#bindRelayDataSocket(sessionId, "initiator", timeoutMs);
	}

	async #connectOnce(): Promise<void> {
		const endpoint = parseEndpoint(this.#options.relayEndpoint);
		const timeoutMs = this.#options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
		const socket = connectTcp({ host: endpoint.host, port: endpoint.port });
		await new Promise<void>((resolve, reject) => {
			const timer = setTimeout(() => {
				socket.destroy();
				reject(new Error(`Relay connection to ${this.#options.relayEndpoint} timed out`));
			}, timeoutMs);
			timer.unref();
			socket.once("error", error => {
				clearTimeout(timer);
				reject(error);
			});
			socket.once("connect", () => {
				clearTimeout(timer);
				resolve();
			});
		});

		const sentAt = Date.now();
		const unsigned = {
			kind: "register",
			machineUuid: this.#options.identity.machineUuid,
			displayName: this.#options.identity.displayName,
			envelopePublicKey: this.#options.identity.envelopePublicKey,
			listenEndpoint: this.#options.identity.listenEndpoint,
			sentAt,
		};
		writeJsonLine(socket, {
			...unsigned,
			signature: signEnvelope(this.#options.identity.envelopePrivateKeyPem, DOMAINS.relayRegister, unsigned),
		});

		const ack = await readJsonLinePreservingRemainder(socket, timeoutMs);
		if (ack.kind !== "registered") {
			socket.destroy();
			throw new Error(typeof ack.message === "string" ? ack.message : "Relay rejected registration");
		}
		if (typeof ack.stunEndpoint === "string") {
			// Replace wildcard STUN host with the relay TCP host we actually dialed.
			const parsedStun = parseEndpoint(ack.stunEndpoint);
			const host = isWildcardHost(parsedStun.host) ? endpoint.host : parsedStun.host;
			this.#relayStunEndpoint = formatEndpoint({ host, port: parsedStun.port });
		}

		this.#controlSocket = socket;
		this.#connected = true;
		this.#reconnectDelayMs = 500;

		this.#detachLines = attachLineReader(
			socket,
			message => this.#handleControlMessage(message),
			() => socket.destroy(),
		);
		socket.once("close", () => {
			if (this.#controlSocket !== socket) return;
			this.#detachLines?.();
			this.#detachLines = undefined;
			this.#controlSocket = undefined;
			this.#connected = false;
			if (!this.#stopped) {
				const delay = this.#reconnectDelayMs;
				this.#reconnectDelayMs = Math.min(10_000, this.#reconnectDelayMs * 2);
				this.#reconnectTimer = setTimeout(() => {
					void this.#connectOnce().catch(() => {
						// Next close or retry loop will continue.
						if (!this.#stopped && !this.#connected) {
							this.#scheduleReconnect();
						}
					});
				}, delay);
				this.#reconnectTimer.unref();
			}
		});
		socket.resume();
	}

	#scheduleReconnect(): void {
		if (this.#stopped || this.#reconnectTimer) return;
		const delay = this.#reconnectDelayMs;
		this.#reconnectDelayMs = Math.min(10_000, this.#reconnectDelayMs * 2);
		this.#reconnectTimer = setTimeout(() => {
			this.#reconnectTimer = undefined;
			void this.#connectOnce().catch(() => {
				if (!this.#stopped && !this.#connected) this.#scheduleReconnect();
			});
		}, delay);
		this.#reconnectTimer.unref();
	}

	#handleControlMessage(message: Record<string, unknown>): void {
		switch (message.kind) {
			case "peers": {
				const requestId = typeof message.requestId === "string" ? message.requestId : undefined;
				if (!requestId) return;
				const pending = this.#pendingListPeers.get(requestId);
				if (!pending) return;
				this.#pendingListPeers.delete(requestId);
				clearTimeout(pending.timer);
				const peers = Array.isArray(message.peers) ? (message.peers as RelayPeerRecord[]) : [];
				pending.resolve(peers);
				return;
			}
			case "punch_ready": {
				const sessionId = typeof message.sessionId === "string" ? message.sessionId : undefined;
				const endpoint = typeof message.endpoint === "string" ? message.endpoint : undefined;
				if (!sessionId || !endpoint) return;
				const pending = this.#pendingPunch.get(sessionId);
				if (!pending) return;
				this.#pendingPunch.delete(sessionId);
				clearTimeout(pending.timer);
				pending.resolve(endpoint);
				return;
			}
			case "punch_failed": {
				const sessionId = typeof message.sessionId === "string" ? message.sessionId : undefined;
				if (!sessionId) return;
				const pending = this.#pendingPunch.get(sessionId);
				if (!pending) return;
				this.#pendingPunch.delete(sessionId);
				clearTimeout(pending.timer);
				pending.reject(new Error(typeof message.error === "string" ? message.error : "UDP hole-punch failed"));
				return;
			}
			case "punch_offer": {
				void this.#acceptPunchOffer(message).catch(() => {});
				return;
			}
			case "relay_incoming": {
				void this.#acceptRelayIncoming(message).catch(() => {});
				return;
			}
		}
	}

	async #acceptPunchOffer(message: Record<string, unknown>): Promise<void> {
		const sessionId = expectUuid(message.sessionId, "sessionId");
		const fromMachineUuid = expectUuid(message.fromMachineUuid, "fromMachineUuid");
		const remoteEndpoint = parseEndpoint(expectSafeText(message.endpoint, "endpoint", 256));
		const kindMode = expectTunnelKind(message.kindMode);
		const control = this.#controlSocket;
		if (!control || !this.#connected) return;

		if (this.#options.disableHolePunch) {
			writeJsonLine(control, {
				kind: "punch_reject",
				sessionId,
				targetMachineUuid: fromMachineUuid,
				error: "UDP hole-punching is disabled on responder",
			});
			return;
		}

		const udpSocket = await this.#bindEphemeralUdp();
		try {
			const localEndpoint = await this.#discoverOwnUdpEndpoint(udpSocket);
			writeJsonLine(control, {
				kind: "punch_accept",
				sessionId,
				targetMachineUuid: fromMachineUuid,
				endpoint: formatEndpoint(localEndpoint),
			});
			const stream = await performUdpHolePunch({
				socket: udpSocket,
				remoteHost: remoteEndpoint.host,
				remotePort: remoteEndpoint.port,
				sessionTag: sessionTagFromId(sessionId),
				timeoutMs: this.#options.holePunchTimeoutMs ?? DEFAULT_HOLE_PUNCH_TIMEOUT_MS,
				ownSocket: true,
			});
			this.#onIncomingTunnel?.(stream, kindMode, "holepunch");
		} catch {
			try {
				udpSocket.close();
			} catch {
				// Ignore.
			}
		}
	}

	async #acceptRelayIncoming(message: Record<string, unknown>): Promise<void> {
		const sessionId = expectUuid(message.sessionId, "sessionId");
		const kindMode = expectTunnelKind(message.kindMode);
		const socket = await this.#bindRelayDataSocket(
			sessionId,
			"responder",
			this.#options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS,
		);
		this.#onIncomingTunnel?.(socket, kindMode, "relay");
	}

	async #bindRelayDataSocket(sessionId: string, role: "initiator" | "responder", timeoutMs: number): Promise<Socket> {
		const endpoint = parseEndpoint(this.#options.relayEndpoint);
		const socket = connectTcp({ host: endpoint.host, port: endpoint.port });
		try {
			await new Promise<void>((resolve, reject) => {
				const timer = setTimeout(() => {
					socket.destroy();
					reject(new Error("Relay data socket connection timed out"));
				}, timeoutMs);
				timer.unref();
				socket.once("error", error => {
					clearTimeout(timer);
					reject(error);
				});
				socket.once("connect", () => {
					clearTimeout(timer);
					resolve();
				});
			});
			const sentAt = Date.now();
			const unsigned = {
				kind: "relay_bind",
				sessionId,
				machineUuid: this.#options.identity.machineUuid,
				role,
				sentAt,
			};
			writeJsonLine(socket, {
				...unsigned,
				signature: signEnvelope(this.#options.identity.envelopePrivateKeyPem, DOMAINS.relayBind, unsigned),
			});
			const response = await readJsonLinePreservingRemainder(socket, timeoutMs);
			if (response.kind !== "relay_bound") {
				throw new Error(typeof response.message === "string" ? response.message : "Relay bind failed");
			}
			return socket;
		} catch (error) {
			socket.destroy();
			throw error;
		}
	}

	async #bindEphemeralUdp(): Promise<UdpSocket> {
		const socket = createUdpSocket("udp4");
		await new Promise<void>((resolve, reject) => {
			socket.once("error", reject);
			socket.bind(0, this.#options.udpBindHost ?? "0.0.0.0", () => {
				socket.off("error", reject);
				resolve();
			});
		});
		return socket;
	}

	async #discoverOwnUdpEndpoint(udpSocket: UdpSocket): Promise<{ host: string; port: number }> {
		if (this.#options.resolveUdpEndpoint) {
			return this.#options.resolveUdpEndpoint(udpSocket);
		}
		const stunServers = [
			...(this.#options.stunServers ?? []),
			...(this.#relayStunEndpoint ? [this.#relayStunEndpoint] : []),
		];
		if (stunServers.length > 0) {
			try {
				const discovered = await discoverStunEndpoint({
					socket: udpSocket,
					servers: stunServers,
					timeoutMs: 1_200,
				});
				return { host: discovered.host, port: discovered.port };
			} catch {
				// Fall back to local interface IP + bound UDP port.
			}
		}
		const addr = udpSocket.address();
		const host = isWildcardHost(addr.address) ? detectLocalNonLoopbackIpv4() : addr.address;
		return { host, port: addr.port };
	}
}
