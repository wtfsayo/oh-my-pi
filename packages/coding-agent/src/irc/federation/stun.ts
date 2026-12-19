import { randomBytes } from "node:crypto";
import { createSocket as createUdpSocket, type RemoteInfo, type Socket as UdpSocket } from "node:dgram";
import { isIP } from "node:net";
import { parseEndpoint } from "./protocol";

/** RFC 5389 fixed magic cookie. */
export const STUN_MAGIC_COOKIE = 0x2112a442;
const STUN_HEADER_BYTES = 20;
const STUN_BINDING_REQUEST = 0x0001;
const STUN_BINDING_SUCCESS = 0x0101;
const ATTR_MAPPED_ADDRESS = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS = 0x0020;
const FAMILY_IPV4 = 0x01;
const FAMILY_IPV6 = 0x02;

export const DEFAULT_STUN_SERVERS = ["stun.l.google.com:19302", "stun.cloudflare.com:3478"] as const;

export interface StunEndpoint {
	host: string;
	port: number;
	server: string;
}

export interface StunDiscoverOptions {
	/** STUN server list (`host:port`). Defaults to {@link DEFAULT_STUN_SERVERS}. */
	servers?: readonly string[];
	/** Existing bound UDP socket to probe from so the NAT mapping belongs to that socket. */
	socket?: UdpSocket;
	/** Per-server timeout in milliseconds. Default 1500ms. */
	timeoutMs?: number;
}

/** Encode an RFC 5389 STUN Binding Request. */
export function buildStunBindingRequest(transactionId: Buffer = randomBytes(12)): {
	packet: Buffer;
	transactionId: Buffer;
} {
	if (transactionId.length !== 12) {
		throw new Error("STUN transaction ID must be exactly 12 bytes");
	}
	const packet = Buffer.alloc(STUN_HEADER_BYTES);
	packet.writeUInt16BE(STUN_BINDING_REQUEST, 0);
	packet.writeUInt16BE(0, 2);
	packet.writeUInt32BE(STUN_MAGIC_COOKIE, 4);
	transactionId.copy(packet, 8);
	return { packet, transactionId: Buffer.from(transactionId) };
}

function encodeIpv4Bytes(host: string): Buffer {
	const parts = host.split(".").map(Number);
	if (parts.length !== 4 || parts.some(part => !Number.isInteger(part) || part < 0 || part > 255)) {
		throw new Error(`Invalid IPv4 address: ${host}`);
	}
	return Buffer.from(parts);
}

function encodeIpv6Bytes(host: string): Buffer {
	const bare = host.replace(/^\[|\]$/g, "");
	const halves = bare.split("::");
	if (halves.length > 2) throw new Error(`Invalid IPv6 address: ${host}`);
	const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
	const right = halves[1] ? halves[1].split(":").filter(Boolean) : [];
	const missing = 8 - (left.length + right.length);
	if (missing < 0 || (halves.length === 1 && missing !== 0)) {
		throw new Error(`Invalid IPv6 address: ${host}`);
	}
	const groups = [...left, ...Array.from({ length: missing }, () => "0"), ...right];
	const out = Buffer.alloc(16);
	for (let index = 0; index < 8; index++) {
		const value = Number.parseInt(groups[index], 16);
		if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
			throw new Error(`Invalid IPv6 address: ${host}`);
		}
		out.writeUInt16BE(value, index * 2);
	}
	return out;
}

function formatIpv6(bytes: Buffer): string {
	const groups: string[] = [];
	for (let index = 0; index < 16; index += 2) {
		groups.push(bytes.readUInt16BE(index).toString(16));
	}
	return groups.join(":");
}

/** Check whether a UDP packet is an RFC 5389 STUN Binding Request and extract its 12-byte transaction ID. */
export function parseStunBindingRequest(packet: Buffer): Buffer | undefined {
	if (packet.length < STUN_HEADER_BYTES) return undefined;
	if (packet.readUInt16BE(0) !== STUN_BINDING_REQUEST) return undefined;
	if (packet.readUInt32BE(4) !== STUN_MAGIC_COOKIE) return undefined;
	const messageLength = packet.readUInt16BE(2);
	if (STUN_HEADER_BYTES + messageLength > packet.length) return undefined;
	return Buffer.from(packet.subarray(8, 20));
}

/** Encode an RFC 5389 STUN Binding Success Response containing XOR-MAPPED-ADDRESS. */
export function buildStunBindingSuccessResponse(transactionId: Buffer, mappedHost: string, mappedPort: number): Buffer {
	if (transactionId.length !== 12) {
		throw new Error("STUN transaction ID must be exactly 12 bytes");
	}
	if (!Number.isInteger(mappedPort) || mappedPort < 1 || mappedPort > 65_535) {
		throw new Error(`Invalid STUN mapped port: ${mappedPort}`);
	}
	const normalizedHost = mappedHost.startsWith("::ffff:") ? mappedHost.slice(7) : mappedHost;
	const ipVersion = isIP(normalizedHost);
	if (ipVersion !== 4 && ipVersion !== 6) {
		throw new Error(`Invalid STUN mapped IP: ${mappedHost}`);
	}

	const addrBytes = ipVersion === 4 ? encodeIpv4Bytes(normalizedHost) : encodeIpv6Bytes(normalizedHost);
	const family = ipVersion === 4 ? FAMILY_IPV4 : FAMILY_IPV6;
	const xorPort = mappedPort ^ (STUN_MAGIC_COOKIE >>> 16);
	const mask = Buffer.alloc(16);
	mask.writeUInt32BE(STUN_MAGIC_COOKIE, 0);
	transactionId.copy(mask, 4);
	const xorAddr = Buffer.alloc(addrBytes.length);
	for (let index = 0; index < addrBytes.length; index++) {
		xorAddr[index] = addrBytes[index] ^ mask[index];
	}

	const attrValueLen = 4 + xorAddr.length;
	const attrBytes = Buffer.alloc(4 + attrValueLen);
	attrBytes.writeUInt16BE(ATTR_XOR_MAPPED_ADDRESS, 0);
	attrBytes.writeUInt16BE(attrValueLen, 2);
	attrBytes[4] = 0;
	attrBytes[5] = family;
	attrBytes.writeUInt16BE(xorPort, 6);
	xorAddr.copy(attrBytes, 8);

	const header = Buffer.alloc(STUN_HEADER_BYTES);
	header.writeUInt16BE(STUN_BINDING_SUCCESS, 0);
	header.writeUInt16BE(attrBytes.length, 2);
	header.writeUInt32BE(STUN_MAGIC_COOKIE, 4);
	transactionId.copy(header, 8);
	return Buffer.concat([header, attrBytes]);
}

function decodeAddressAttribute(
	value: Buffer,
	xor: boolean,
	transactionId: Buffer,
): { host: string; port: number } | undefined {
	if (value.length < 8) return undefined;
	const family = value[1];
	const rawPort = value.readUInt16BE(2);
	const port = xor ? rawPort ^ (STUN_MAGIC_COOKIE >>> 16) : rawPort;
	if (port < 1 || port > 65_535) return undefined;

	if (family === FAMILY_IPV4) {
		if (value.length < 8) return undefined;
		const addr = Buffer.from(value.subarray(4, 8));
		if (xor) {
			const cookie = Buffer.alloc(4);
			cookie.writeUInt32BE(STUN_MAGIC_COOKIE, 0);
			for (let index = 0; index < 4; index++) addr[index] ^= cookie[index];
		}
		return { host: `${addr[0]}.${addr[1]}.${addr[2]}.${addr[3]}`, port };
	}
	if (family === FAMILY_IPV6) {
		if (value.length < 20) return undefined;
		const addr = Buffer.from(value.subarray(4, 20));
		if (xor) {
			const mask = Buffer.alloc(16);
			mask.writeUInt32BE(STUN_MAGIC_COOKIE, 0);
			transactionId.copy(mask, 4);
			for (let index = 0; index < 16; index++) addr[index] ^= mask[index];
		}
		return { host: formatIpv6(addr), port };
	}
	return undefined;
}

/** Decode an RFC 5389 STUN Binding Success Response, preferring XOR-MAPPED-ADDRESS over MAPPED-ADDRESS. */
export function parseStunBindingResponse(
	packet: Buffer,
	expectedTransactionId: Buffer,
): { host: string; port: number } | undefined {
	if (packet.length < STUN_HEADER_BYTES || expectedTransactionId.length !== 12) return undefined;
	if (packet.readUInt16BE(0) !== STUN_BINDING_SUCCESS) return undefined;
	if (packet.readUInt32BE(4) !== STUN_MAGIC_COOKIE) return undefined;
	const messageLength = packet.readUInt16BE(2);
	if (STUN_HEADER_BYTES + messageLength > packet.length) return undefined;
	const txId = packet.subarray(8, 20);
	if (!txId.equals(expectedTransactionId)) return undefined;

	let mappedFallback: { host: string; port: number } | undefined;
	let offset = STUN_HEADER_BYTES;
	const end = STUN_HEADER_BYTES + messageLength;
	while (offset + 4 <= end) {
		const attrType = packet.readUInt16BE(offset);
		const attrLength = packet.readUInt16BE(offset + 2);
		const valueStart = offset + 4;
		const valueEnd = valueStart + attrLength;
		if (valueEnd > end) break;
		const value = packet.subarray(valueStart, valueEnd);
		if (attrType === ATTR_XOR_MAPPED_ADDRESS) {
			const decoded = decodeAddressAttribute(value, true, expectedTransactionId);
			if (decoded) return decoded;
		} else if (attrType === ATTR_MAPPED_ADDRESS && !mappedFallback) {
			mappedFallback = decodeAddressAttribute(value, false, expectedTransactionId);
		}
		// STUN attributes are padded to 4-byte boundaries.
		const padded = (attrLength + 3) & ~3;
		offset = valueStart + padded;
	}
	return mappedFallback;
}

async function probeSingleStunServer(socket: UdpSocket, server: string, timeoutMs: number): Promise<StunEndpoint> {
	const endpoint = parseEndpoint(server);
	const { packet, transactionId } = buildStunBindingRequest();
	const deferred = Promise.withResolvers<StunEndpoint>();

	const onMessage = (message: Buffer, _rinfo: RemoteInfo): void => {
		const parsed = parseStunBindingResponse(message, transactionId);
		if (!parsed) return;
		cleanup();
		deferred.resolve({ host: parsed.host, port: parsed.port, server });
	};
	const onError = (error: Error): void => {
		cleanup();
		deferred.reject(error);
	};
	const timer = setTimeout(() => {
		cleanup();
		deferred.reject(new Error(`STUN probe to ${server} timed out after ${timeoutMs}ms`));
	}, timeoutMs);
	timer.unref();

	const retryTimer = setTimeout(
		() => {
			try {
				socket.send(packet, endpoint.port, endpoint.host);
			} catch {
				// Ignore retry send error; primary timer handles timeout.
			}
		},
		Math.min(400, Math.floor(timeoutMs / 3)),
	);
	retryTimer.unref();

	const cleanup = (): void => {
		clearTimeout(timer);
		clearTimeout(retryTimer);
		socket.off("message", onMessage);
		socket.off("error", onError);
	};

	socket.on("message", onMessage);
	socket.once("error", onError);
	socket.send(packet, endpoint.port, endpoint.host, error => {
		if (error) onError(error);
	});

	return deferred.promise;
}

/**
 * Discover the reflexive public UDP address (`host:port`) seen by a STUN server.
 * When `socket` is provided, probes run directly on that socket so the NAT mapping
 * applies to subsequent UDP hole-punching packets on the same socket.
 */
export async function discoverStunEndpoint(options: StunDiscoverOptions = {}): Promise<StunEndpoint> {
	const servers = options.servers && options.servers.length > 0 ? options.servers : DEFAULT_STUN_SERVERS;
	const timeoutMs = options.timeoutMs ?? 1_500;
	const ownSocket = !options.socket;
	const socket = options.socket ?? createUdpSocket("udp4");

	if (ownSocket) {
		await new Promise<void>((resolve, reject) => {
			socket.once("error", reject);
			socket.bind(0, () => {
				socket.off("error", reject);
				resolve();
			});
		});
	}

	let lastError: Error | undefined;
	try {
		for (const server of servers) {
			try {
				return await probeSingleStunServer(socket, server, timeoutMs);
			} catch (error) {
				lastError = error instanceof Error ? error : new Error(String(error));
			}
		}
		throw lastError ?? new Error("All STUN servers failed");
	} finally {
		if (ownSocket) {
			try {
				socket.close();
			} catch {
				// Ignore close error.
			}
		}
	}
}
