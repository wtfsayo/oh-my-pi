import { createSocket as createUdpSocket, type Socket as UdpSocket } from "node:dgram";
import { connect as connectTcp } from "node:net";
import { isIP } from "node:net";
import { derivedFederationEndpoint, formatEndpoint, isWildcardHost, parseEndpoint } from "./protocol";
import type { FederationRelayClient } from "./relay";

/** Default OMP federation pairing port (federation mTLS listens on port + 1). */
export const DEFAULT_FEDERATION_PORT = 44_270;

export const MDNS_SERVICE_TYPE = "_omp-fed._tcp.local";
export const MDNS_MULTICAST_ADDRESS = "224.0.0.251";
export const MDNS_MULTICAST_PORT = 5353;

const DNS_TYPE_A = 1;
const DNS_TYPE_PTR = 12;
const DNS_TYPE_TXT = 16;
const DNS_TYPE_AAAA = 28;
const DNS_TYPE_SRV = 33;
const DNS_CLASS_IN = 1;
const DNS_CLASS_CACHE_FLUSH = 0x8001;
const MAX_DNS_PACKET_BYTES = 4096;
const MAX_DNS_POINTER_JUMPS = 32;
const DEFAULT_DISCOVER_TIMEOUT_MS = 1_500;
const TAILSCALE_STATUS_TIMEOUT_MS = 5_000;
const MAX_PROBE_CONCURRENCY = 16;

export interface DiscoveryAdvertisement {
	machineUuid: string;
	displayName: string;
	pairingEndpoint: string;
}

export interface DiscoveredPeer {
	source: "mdns" | "tailscale" | "relay";
	displayName: string;
	host: string;
	port: number;
	pairingEndpoint: string;
	federationEndpoint: string;
	machineUuid?: string;
	tailscaleDnsName?: string;
	seenAt: number;
	paired?: boolean;
	pairedMachineUuid?: string;
	endpointChanged?: boolean;
}

export interface DiscoverOptions {
	timeoutMs?: number;
	/** Additional pairing ports to probe on Tailnet peers alongside the default port. */
	ports?: number[];
	/** Include online Tailnet peers whose OMP federation port did not answer TCP probe. */
	includeOfflineServices?: boolean;
}

export interface DiscoveryProvider {
	readonly name: "mdns" | "tailscale" | "relay";
	start?(advertisement: DiscoveryAdvertisement): Promise<void>;
	stop?(): Promise<void>;
	discover(options?: DiscoverOptions): Promise<DiscoveredPeer[]>;
}

export interface DiscoveryLogger {
	debug?(message: string, fields?: Record<string, unknown>): void;
	warn?(message: string, fields?: Record<string, unknown>): void;
}

function encodeDnsName(name: string): Buffer {
	const normalized = name.replace(/\.$/, "");
	if (!normalized) return Buffer.from([0]);
	const labels = normalized.split(".");
	const parts: Buffer[] = [];
	let total = 1;
	for (const label of labels) {
		const bytes = Buffer.from(label, "utf8");
		if (bytes.length === 0 || bytes.length > 63) {
			throw new Error(`Invalid DNS label length in ${JSON.stringify(name)}`);
		}
		total += 1 + bytes.length;
		if (total > 255) throw new Error(`DNS name exceeds 255 bytes: ${JSON.stringify(name)}`);
		parts.push(Buffer.from([bytes.length]), bytes);
	}
	parts.push(Buffer.from([0]));
	return Buffer.concat(parts);
}

function decodeDnsName(packet: Buffer, offset: number): { name: string; nextOffset: number } {
	const labels: string[] = [];
	const visited = new Set<number>();
	let cursor = offset;
	let jumped = false;
	let endOffset = offset;
	let jumps = 0;
	let totalLength = 0;

	while (cursor < packet.length) {
		const len = packet[cursor];
		if (len === 0) {
			if (!jumped) endOffset = cursor + 1;
			return { name: labels.join("."), nextOffset: endOffset };
		}
		if ((len & 0xc0) === 0xc0) {
			if (cursor + 1 >= packet.length) throw new Error("Truncated DNS name pointer");
			const pointer = ((len & 0x3f) << 8) | packet[cursor + 1];
			if (pointer >= packet.length) throw new Error("Out-of-bounds DNS name pointer");
			if (visited.has(pointer) || ++jumps > MAX_DNS_POINTER_JUMPS) {
				throw new Error("DNS compression pointer loop");
			}
			visited.add(pointer);
			if (!jumped) endOffset = cursor + 2;
			jumped = true;
			cursor = pointer;
			continue;
		}
		if ((len & 0xc0) !== 0) throw new Error("Unsupported DNS label type");
		cursor += 1;
		if (cursor + len > packet.length) throw new Error("Truncated DNS label");
		totalLength += len + 1;
		if (totalLength > 255) throw new Error("DNS name exceeds 255 bytes");
		labels.push(packet.subarray(cursor, cursor + len).toString("utf8"));
		cursor += len;
	}
	throw new Error("Unterminated DNS name");
}

function encodeTxtRecords(entries: Record<string, string>): Buffer {
	const parts: Buffer[] = [];
	for (const [key, value] of Object.entries(entries)) {
		const raw = Buffer.from(`${key}=${value}`, "utf8");
		if (raw.length > 255) continue;
		parts.push(Buffer.from([raw.length]), raw);
	}
	return parts.length > 0 ? Buffer.concat(parts) : Buffer.from([0]);
}

function decodeTxtRecords(rdata: Buffer): Record<string, string> {
	const result: Record<string, string> = {};
	let offset = 0;
	while (offset < rdata.length) {
		const len = rdata[offset++];
		if (len === 0) continue;
		if (offset + len > rdata.length) break;
		const entry = rdata.subarray(offset, offset + len).toString("utf8");
		offset += len;
		const eq = entry.indexOf("=");
		if (eq > 0) {
			result[entry.slice(0, eq)] = entry.slice(eq + 1);
		}
	}
	return result;
}

function encodeResourceRecord(name: string, type: number, klass: number, ttl: number, rdata: Buffer): Buffer {
	const header = Buffer.alloc(10);
	header.writeUInt16BE(type, 0);
	header.writeUInt16BE(klass, 2);
	header.writeUInt32BE(ttl, 4);
	header.writeUInt16BE(rdata.length, 8);
	return Buffer.concat([encodeDnsName(name), header, rdata]);
}

function encodeIpv4(host: string): Buffer | undefined {
	if (isIP(host) !== 4) return undefined;
	const octets = host.split(".").map(Number);
	if (octets.length !== 4 || octets.some(o => !Number.isInteger(o) || o < 0 || o > 255)) return undefined;
	return Buffer.from(octets);
}

function sanitizeMdnsLabel(text: string, fallback: string): string {
	const cleaned = text
		.trim()
		.replace(/[^A-Za-z0-9_-]+/g, "-")
		.replace(/-+/g, "-")
		.replace(/^-|-$/g, "")
		.slice(0, 48);
	return cleaned || fallback;
}

/** Encode an mDNS PTR query for `_omp-fed._tcp.local.`. */
export function encodeMdnsQuery(serviceType = MDNS_SERVICE_TYPE): Buffer {
	const header = Buffer.alloc(12);
	header.writeUInt16BE(0, 0); // ID = 0 for mDNS
	header.writeUInt16BE(0, 2); // Standard query
	header.writeUInt16BE(1, 4); // QDCOUNT = 1
	const qname = encodeDnsName(serviceType);
	const qtail = Buffer.alloc(4);
	qtail.writeUInt16BE(DNS_TYPE_PTR, 0);
	qtail.writeUInt16BE(DNS_CLASS_IN, 2);
	return Buffer.concat([header, qname, qtail]);
}

/** Encode an mDNS announcement/response carrying PTR, SRV, TXT, and optional A records. */
export function encodeMdnsResponse(
	advertisement: DiscoveryAdvertisement,
	options: { ttlSeconds?: number; serviceType?: string } = {},
): Buffer {
	const ttl = options.ttlSeconds ?? 120;
	const serviceType = options.serviceType ?? MDNS_SERVICE_TYPE;
	const endpoint = parseEndpoint(advertisement.pairingEndpoint);
	const instanceLabel = sanitizeMdnsLabel(
		`${advertisement.displayName}-${advertisement.machineUuid.slice(0, 6)}`,
		advertisement.machineUuid.slice(0, 12),
	);
	const instanceName = `${instanceLabel}.${serviceType}`;
	const targetHost = `${instanceLabel}.local`;

	const ptrRdata = encodeDnsName(instanceName);
	const srvPrefix = Buffer.alloc(6);
	srvPrefix.writeUInt16BE(0, 0); // priority
	srvPrefix.writeUInt16BE(0, 2); // weight
	srvPrefix.writeUInt16BE(endpoint.port, 4);
	const srvRdata = Buffer.concat([srvPrefix, encodeDnsName(targetHost)]);
	const txtRdata = encodeTxtRecords({
		v: "1",
		id: advertisement.machineUuid,
		name: advertisement.displayName.slice(0, 128),
		host: endpoint.host,
		pair: String(endpoint.port),
	});

	const answers: Buffer[] = [
		encodeResourceRecord(serviceType, DNS_TYPE_PTR, DNS_CLASS_IN, ttl, ptrRdata),
		encodeResourceRecord(instanceName, DNS_TYPE_SRV, DNS_CLASS_CACHE_FLUSH, ttl, srvRdata),
		encodeResourceRecord(instanceName, DNS_TYPE_TXT, DNS_CLASS_CACHE_FLUSH, ttl, txtRdata),
	];
	const ipv4 = encodeIpv4(endpoint.host);
	if (ipv4) {
		answers.push(encodeResourceRecord(targetHost, DNS_TYPE_A, DNS_CLASS_CACHE_FLUSH, ttl, ipv4));
	}

	const header = Buffer.alloc(12);
	header.writeUInt16BE(0, 0); // ID
	header.writeUInt16BE(0x8400, 2); // QR=1, AA=1
	header.writeUInt16BE(0, 4); // QDCOUNT
	header.writeUInt16BE(answers.length, 6); // ANCOUNT
	return Buffer.concat([header, ...answers]);
}

export interface DecodedMdnsPacket {
	isResponse: boolean;
	questions: Array<{ name: string; type: number }>;
	peers: DiscoveredPeer[];
}

/** Decode an mDNS packet safely, returning any `_omp-fed._tcp.local` peer advertisements. */
export function decodeMdnsPacket(
	packet: Buffer,
	remoteAddress?: string,
	serviceType = MDNS_SERVICE_TYPE,
	now = Date.now(),
): DecodedMdnsPacket {
	if (packet.length < 12 || packet.length > MAX_DNS_PACKET_BYTES) {
		throw new Error("Invalid mDNS packet size");
	}
	const flags = packet.readUInt16BE(2);
	const isResponse = (flags & 0x8000) !== 0;
	const qdCount = packet.readUInt16BE(4);
	const anCount = packet.readUInt16BE(6);
	const nsCount = packet.readUInt16BE(8);
	const arCount = packet.readUInt16BE(10);
	const totalRecords = anCount + nsCount + arCount;
	if (qdCount > 64 || totalRecords > 128) throw new Error("Excessive DNS record count");

	let offset = 12;
	const questions: Array<{ name: string; type: number }> = [];
	for (let i = 0; i < qdCount; i++) {
		const decoded = decodeDnsName(packet, offset);
		offset = decoded.nextOffset;
		if (offset + 4 > packet.length) throw new Error("Truncated DNS question");
		const type = packet.readUInt16BE(offset);
		offset += 4;
		questions.push({ name: decoded.name.toLowerCase(), type });
	}

	const ptrTargets = new Set<string>();
	const srvByName = new Map<string, { port: number; target: string }>();
	const txtByName = new Map<string, Record<string, string>>();
	const addrByHost = new Map<string, string>();

	for (let i = 0; i < totalRecords; i++) {
		const decoded = decodeDnsName(packet, offset);
		offset = decoded.nextOffset;
		if (offset + 10 > packet.length) throw new Error("Truncated DNS resource record");
		const type = packet.readUInt16BE(offset);
		const ttl = packet.readUInt32BE(offset + 4);
		const rdLength = packet.readUInt16BE(offset + 8);
		offset += 10;
		if (offset + rdLength > packet.length) throw new Error("Truncated DNS RDATA");
		const rdataStart = offset;
		const rdata = packet.subarray(rdataStart, rdataStart + rdLength);
		offset += rdLength;

		// TTL 0 is a goodbye packet; ignore it as a live advertisement.
		if (ttl === 0) continue;

		const recordName = decoded.name.toLowerCase();
		if (type === DNS_TYPE_PTR && recordName === serviceType.toLowerCase()) {
			const target = decodeDnsName(packet, rdataStart).name.toLowerCase();
			ptrTargets.add(target);
		} else if (type === DNS_TYPE_SRV && rdLength >= 6) {
			const port = rdata.readUInt16BE(4);
			const target = decodeDnsName(packet, rdataStart + 6).name.toLowerCase();
			srvByName.set(recordName, { port, target });
		} else if (type === DNS_TYPE_TXT) {
			txtByName.set(recordName, decodeTxtRecords(rdata));
		} else if (type === DNS_TYPE_A && rdLength === 4) {
			addrByHost.set(recordName, `${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}`);
		} else if (type === DNS_TYPE_AAAA && rdLength === 16 && !addrByHost.has(recordName)) {
			const groups: string[] = [];
			for (let g = 0; g < 16; g += 2) groups.push(rdata.readUInt16BE(g).toString(16));
			addrByHost.set(recordName, groups.join(":"));
		}
	}

	const serviceSuffix = `.${serviceType.toLowerCase()}`;
	const candidateNames = new Set<string>(ptrTargets);
	for (const name of srvByName.keys()) {
		if (name.endsWith(serviceSuffix)) candidateNames.add(name);
	}

	const peers: DiscoveredPeer[] = [];
	for (const instanceName of candidateNames) {
		const srv = srvByName.get(instanceName);
		const txt = txtByName.get(instanceName) ?? {};
		const port = srv?.port ?? Number(txt.pair);
		if (!Number.isInteger(port) || port < 1 || port >= 65_535) continue;
		const advertisedHost = txt.host && !isWildcardHost(txt.host) ? txt.host : undefined;
		const resolvedHost =
			advertisedHost ??
			(srv ? addrByHost.get(srv.target) : undefined) ??
			(remoteAddress && !isWildcardHost(remoteAddress) ? remoteAddress : undefined);
		if (!resolvedHost) continue;
		const pairingEndpoint = formatEndpoint({ host: resolvedHost, port });
		const federationEndpoint = formatEndpoint(derivedFederationEndpoint(pairingEndpoint));
		const displayName = (txt.name || instanceName.slice(0, -serviceSuffix.length) || resolvedHost).slice(0, 128);
		peers.push({
			source: "mdns",
			displayName,
			host: resolvedHost,
			port,
			pairingEndpoint,
			federationEndpoint,
			...(txt.id ? { machineUuid: txt.id } : {}),
			seenAt: now,
		});
	}

	return { isResponse, questions, peers };
}

export interface MdnsDiscoveryOptions {
	multicastAddress?: string;
	port?: number;
	serviceType?: string;
	logger?: DiscoveryLogger;
}

/** Zero-dependency RFC 6762 LAN mDNS / DNS-SD discovery provider for `_omp-fed._tcp.local.`. */
export class MdnsDiscoveryProvider implements DiscoveryProvider {
	readonly name = "mdns" as const;
	readonly #multicastAddress: string;
	readonly #port: number;
	readonly #serviceType: string;
	readonly #logger?: DiscoveryLogger;
	#socket: UdpSocket | undefined;
	#advertisement: DiscoveryAdvertisement | undefined;
	#discovered = new Map<string, DiscoveredPeer>();
	#listeners = new Set<(peer: DiscoveredPeer) => void>();

	constructor(options: MdnsDiscoveryOptions = {}) {
		this.#multicastAddress = options.multicastAddress ?? MDNS_MULTICAST_ADDRESS;
		this.#port = options.port ?? MDNS_MULTICAST_PORT;
		this.#serviceType = options.serviceType ?? MDNS_SERVICE_TYPE;
		this.#logger = options.logger;
	}

	async start(advertisement: DiscoveryAdvertisement): Promise<void> {
		this.#advertisement = advertisement;
		if (this.#socket) {
			this.#announce();
			return;
		}
		const socket = createUdpSocket({ type: "udp4", reuseAddr: true });
		try {
			await new Promise<void>((resolve, reject) => {
				const onError = (error: Error) => {
					socket.off("listening", onListening);
					reject(error);
				};
				const onListening = () => {
					socket.off("error", onError);
					resolve();
				};
				socket.once("error", onError);
				socket.once("listening", onListening);
				socket.bind(this.#port);
			});
			socket.setMulticastLoopback(true);
			socket.setMulticastTTL(255);
			try {
				socket.addMembership(this.#multicastAddress);
			} catch (error) {
				this.#logger?.warn?.("mDNS multicast join unavailable", {
					error: error instanceof Error ? error.message : String(error),
				});
			}
			socket.on("message", (msg, rinfo) => this.#onPacket(msg, rinfo.address));
			socket.on("error", error => {
				this.#logger?.debug?.("mDNS socket error", { error: error.message });
			});
			socket.unref();
			this.#socket = socket;
			this.#announce();
		} catch (error) {
			try {
				socket.close();
			} catch {
				// Ignore close errors after failed bind.
			}
			this.#logger?.warn?.("mDNS discovery unavailable", {
				error: error instanceof Error ? error.message : String(error),
			});
		}
	}

	async stop(): Promise<void> {
		const socket = this.#socket;
		this.#socket = undefined;
		if (!socket) return;
		if (this.#advertisement) {
			try {
				const goodbye = encodeMdnsResponse(this.#advertisement, { ttlSeconds: 0, serviceType: this.#serviceType });
				socket.send(goodbye, this.#port, this.#multicastAddress);
			} catch {
				// Best-effort goodbye packet.
			}
		}
		await new Promise<void>(resolve => {
			try {
				socket.close(() => resolve());
			} catch {
				resolve();
			}
		});
	}

	async discover(options: DiscoverOptions = {}): Promise<DiscoveredPeer[]> {
		const timeoutMs = Math.max(50, Math.min(options.timeoutMs ?? DEFAULT_DISCOVER_TIMEOUT_MS, 10_000));
		const seen = new Map<string, DiscoveredPeer>();
		const now = Date.now();
		for (const peer of this.#discovered.values()) {
			if (now - peer.seenAt <= 120_000 && !this.#isSelf(peer)) {
				seen.set(peer.machineUuid ?? peer.pairingEndpoint, peer);
			}
		}
		const onPeer = (peer: DiscoveredPeer) => {
			if (!this.#isSelf(peer)) {
				seen.set(peer.machineUuid ?? peer.pairingEndpoint, peer);
			}
		};
		this.#listeners.add(onPeer);

		let ephemeralSocket: UdpSocket | undefined;
		try {
			const query = encodeMdnsQuery(this.#serviceType);
			if (this.#socket) {
				this.#socket.send(query, this.#port, this.#multicastAddress);
			} else {
				ephemeralSocket = createUdpSocket({ type: "udp4", reuseAddr: true });
				await new Promise<void>((resolve, reject) => {
					ephemeralSocket!.once("error", reject);
					ephemeralSocket!.once("listening", resolve);
					ephemeralSocket!.bind(0);
				}).catch(() => {
					try {
						ephemeralSocket?.close();
					} catch {}
					ephemeralSocket = undefined;
				});
				if (ephemeralSocket) {
					ephemeralSocket.on("message", (msg, rinfo) => this.#onPacket(msg, rinfo.address));
					ephemeralSocket.unref();
					ephemeralSocket.send(query, this.#port, this.#multicastAddress);
				}
			}
			await Bun.sleep(timeoutMs);
		} catch (error) {
			this.#logger?.debug?.("mDNS discover failed", {
				error: error instanceof Error ? error.message : String(error),
			});
		} finally {
			this.#listeners.delete(onPeer);
			if (ephemeralSocket) {
				try {
					ephemeralSocket.close();
				} catch {
					// Ignore close error.
				}
			}
		}
		return [...seen.values()];
	}

	#announce(): void {
		if (!this.#socket || !this.#advertisement) return;
		try {
			const packet = encodeMdnsResponse(this.#advertisement, { serviceType: this.#serviceType });
			this.#socket.send(packet, this.#port, this.#multicastAddress);
		} catch (error) {
			this.#logger?.debug?.("mDNS announce failed", {
				error: error instanceof Error ? error.message : String(error),
			});
		}
	}

	#isSelf(peer: DiscoveredPeer): boolean {
		if (!this.#advertisement) return false;
		if (peer.machineUuid && peer.machineUuid === this.#advertisement.machineUuid) return true;
		return peer.pairingEndpoint === this.#advertisement.pairingEndpoint;
	}

	#onPacket(msg: Buffer, remoteAddress: string): void {
		let decoded: DecodedMdnsPacket;
		try {
			decoded = decodeMdnsPacket(msg, remoteAddress, this.#serviceType);
		} catch {
			return;
		}
		if (
			!decoded.isResponse &&
			this.#advertisement &&
			decoded.questions.some(q => q.name === this.#serviceType.toLowerCase())
		) {
			this.#announce();
		}
		for (const peer of decoded.peers) {
			if (this.#isSelf(peer)) continue;
			this.#discovered.set(peer.machineUuid ?? peer.pairingEndpoint, peer);
			for (const listener of this.#listeners) listener(peer);
		}
	}
}

export interface TailscaleStatusPeer {
	HostName?: string;
	DNSName?: string;
	TailscaleIPs?: string[];
	Online?: boolean;
	Active?: boolean;
}

export interface TailscaleStatus {
	Self?: TailscaleStatusPeer;
	Peer?: Record<string, TailscaleStatusPeer>;
}

export interface ParsedTailscalePeer {
	displayName: string;
	host: string;
	dnsName?: string;
	online: boolean;
}

const TAILSCALE_CANDIDATE_PATHS = [
	"/Applications/Tailscale.app/Contents/MacOS/Tailscale",
	"/opt/homebrew/bin/tailscale",
	"/usr/local/bin/tailscale",
	"/usr/bin/tailscale",
];

/** Locate the tailscale CLI binary, checking PATH and macOS app bundle locations. */
export async function detectTailscaleBinary(): Promise<string | undefined> {
	const onPath = Bun.which("tailscale");
	if (onPath) return onPath;
	for (const candidate of TAILSCALE_CANDIDATE_PATHS) {
		if (await Bun.file(candidate).exists()) return candidate;
	}
	return undefined;
}

/** Read `tailscale status --json` locally, returning undefined when Tailscale is unavailable. */
export async function readTailscaleStatus(): Promise<TailscaleStatus | undefined> {
	const binary = await detectTailscaleBinary();
	if (!binary) return undefined;
	const proc = Bun.spawn([binary, "status", "--json"], {
		stdin: "ignore",
		stdout: "pipe",
		stderr: "ignore",
	});
	const timer = setTimeout(() => {
		try {
			proc.kill();
		} catch {
			// Ignore kill errors.
		}
	}, TAILSCALE_STATUS_TIMEOUT_MS);
	timer.unref();
	try {
		const [stdout, exitCode] = await Promise.all([new Response(proc.stdout).text(), proc.exited]);
		if (exitCode !== 0 || !stdout.trim()) return undefined;
		return JSON.parse(stdout) as TailscaleStatus;
	} catch {
		return undefined;
	} finally {
		clearTimeout(timer);
	}
}

function preferredTailscaleIp(ips: readonly string[] | undefined): string | undefined {
	if (!ips || ips.length === 0) return undefined;
	const ipv4 = ips.find(ip => isIP(ip) === 4 && !isWildcardHost(ip));
	if (ipv4) return ipv4;
	return ips.find(ip => isIP(ip) === 6 && !isWildcardHost(ip));
}

/** Detect this machine's Tailscale IPv4 (or IPv6 fallback), if Tailscale is running locally. */
export async function detectLocalTailscaleIp(
	statusProvider: () => Promise<TailscaleStatus | undefined> = readTailscaleStatus,
): Promise<string | undefined> {
	const status = await statusProvider();
	return preferredTailscaleIp(status?.Self?.TailscaleIPs);
}

/** Extract online Tailnet peers from `tailscale status --json`, excluding Self. */
export function parseTailscalePeers(status: TailscaleStatus | undefined): ParsedTailscalePeer[] {
	if (!status?.Peer) return [];
	const selfIps = new Set(status.Self?.TailscaleIPs ?? []);
	const peers: ParsedTailscalePeer[] = [];
	for (const raw of Object.values(status.Peer)) {
		if (!raw || raw.Online !== true) continue;
		const host = preferredTailscaleIp(raw.TailscaleIPs);
		if (!host || selfIps.has(host)) continue;
		const dnsName = raw.DNSName?.replace(/\.$/, "") || undefined;
		const displayName = (raw.HostName?.trim() || dnsName?.split(".")[0] || host).slice(0, 128);
		peers.push({ displayName, host, dnsName, online: true });
	}
	return peers;
}

/** Probe whether a host:port accepts TCP connections within `timeoutMs`. */
export async function probeTcpEndpoint(host: string, port: number, timeoutMs: number): Promise<boolean> {
	return new Promise<boolean>(resolve => {
		let settled = false;
		const done = (ok: boolean) => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			socket.destroy();
			resolve(ok);
		};
		const socket = connectTcp({ host, port });
		const timer = setTimeout(() => done(false), timeoutMs);
		timer.unref();
		socket.once("connect", () => done(true));
		socket.once("error", () => done(false));
	});
}

export interface TailscaleDiscoveryOptions {
	defaultPorts?: number[];
	statusProvider?: () => Promise<TailscaleStatus | undefined>;
	probe?: (host: string, port: number, timeoutMs: number) => Promise<boolean>;
	logger?: DiscoveryLogger;
}

/** Tailnet peer discovery using local `tailscale status --json` plus bounded TCP port probes. */
export class TailscaleDiscoveryProvider implements DiscoveryProvider {
	readonly name = "tailscale" as const;
	readonly #defaultPorts: number[];
	readonly #statusProvider: () => Promise<TailscaleStatus | undefined>;
	readonly #probe: (host: string, port: number, timeoutMs: number) => Promise<boolean>;

	constructor(options: TailscaleDiscoveryOptions = {}) {
		this.#defaultPorts = options.defaultPorts ?? [DEFAULT_FEDERATION_PORT];
		this.#statusProvider = options.statusProvider ?? readTailscaleStatus;
		this.#probe = options.probe ?? probeTcpEndpoint;
	}

	async discover(options: DiscoverOptions = {}): Promise<DiscoveredPeer[]> {
		const status = await this.#statusProvider();
		const tailnetPeers = parseTailscalePeers(status);
		if (tailnetPeers.length === 0) return [];
		const ports = [...new Set([...this.#defaultPorts, ...(options.ports ?? [])])].filter(
			port => Number.isInteger(port) && port >= 1 && port < 65_535,
		);
		if (ports.length === 0) return [];
		const timeoutMs = Math.max(50, Math.min(options.timeoutMs ?? DEFAULT_DISCOVER_TIMEOUT_MS, 10_000));
		const now = Date.now();
		const discovered: DiscoveredPeer[] = [];

		// Probe online Tailnet peers with bounded concurrency.
		const tasks: Array<{ peer: ParsedTailscalePeer; port: number }> = [];
		for (const peer of tailnetPeers) {
			for (const port of ports) tasks.push({ peer, port });
		}
		let cursor = 0;
		const worker = async () => {
			while (cursor < tasks.length) {
				const task = tasks[cursor++];
				const reachable = await this.#probe(task.peer.host, task.port, timeoutMs);
				if (!reachable && !options.includeOfflineServices) continue;
				const pairingEndpoint = formatEndpoint({ host: task.peer.host, port: task.port });
				discovered.push({
					source: "tailscale",
					displayName: task.peer.displayName,
					host: task.peer.host,
					port: task.port,
					pairingEndpoint,
					federationEndpoint: formatEndpoint(derivedFederationEndpoint(pairingEndpoint)),
					...(task.peer.dnsName ? { tailscaleDnsName: task.peer.dnsName } : {}),
					seenAt: now,
				});
			}
		};
		await Promise.all(Array.from({ length: Math.min(MAX_PROBE_CONCURRENCY, tasks.length) }, () => worker()));
		return discovered;
	}
}

export interface DiscoveryPeerLookup {
	listKnownPeers(): Array<{ machineUuid: string; endpoint: string }>;
	refreshPeerEndpoint?(machineUuid: string, candidateEndpoint: string): Promise<boolean>;
}

/**
 * Coordinates multiple untrusted discovery providers (mDNS + Tailscale), deduplicates
 * candidates, annotates paired status, and optionally triggers pinned-mTLS endpoint refresh.
 */
export class DiscoveryManager {
	readonly #providers: readonly DiscoveryProvider[];
	readonly #lookup?: DiscoveryPeerLookup;

	constructor(providers: readonly DiscoveryProvider[], lookup?: DiscoveryPeerLookup) {
		this.#providers = providers;
		this.#lookup = lookup;
	}

	async start(advertisement: DiscoveryAdvertisement): Promise<void> {
		await Promise.allSettled(this.#providers.map(provider => provider.start?.(advertisement)));
	}

	async stop(): Promise<void> {
		await Promise.allSettled(this.#providers.map(provider => provider.stop?.()));
	}

	async discover(options: DiscoverOptions = {}): Promise<DiscoveredPeer[]> {
		const knownPeers = this.#lookup?.listKnownPeers() ?? [];
		const knownPorts = knownPeers
			.map(peer => {
				try {
					return parseEndpoint(peer.endpoint).port;
				} catch {
					return undefined;
				}
			})
			.filter((port): port is number => port !== undefined);
		const mergedPorts = [...new Set([...(options.ports ?? []), ...knownPorts])];
		const results = await Promise.allSettled(
			this.#providers.map(provider => provider.discover({ ...options, ports: mergedPorts })),
		);

		const byKey = new Map<string, DiscoveredPeer>();
		for (const result of results) {
			if (result.status !== "fulfilled") continue;
			for (const peer of result.value) {
				const existingByUuid = peer.machineUuid ? byKey.get(`uuid:${peer.machineUuid}`) : undefined;
				const existingByEndpoint = byKey.get(`ep:${peer.pairingEndpoint}`);
				const existing = existingByUuid ?? existingByEndpoint;
				if (existing) {
					const merged: DiscoveredPeer = {
						...existing,
						machineUuid: existing.machineUuid ?? peer.machineUuid,
						tailscaleDnsName: existing.tailscaleDnsName ?? peer.tailscaleDnsName,
						seenAt: Math.max(existing.seenAt, peer.seenAt),
					};
					if (merged.machineUuid) byKey.set(`uuid:${merged.machineUuid}`, merged);
					byKey.set(`ep:${merged.pairingEndpoint}`, merged);
				} else {
					if (peer.machineUuid) byKey.set(`uuid:${peer.machineUuid}`, peer);
					byKey.set(`ep:${peer.pairingEndpoint}`, peer);
				}
			}
		}

		const unique = [...new Set(byKey.values())];
		const knownByUuid = new Map(knownPeers.map(peer => [peer.machineUuid, peer.endpoint]));
		const knownByEndpoint = new Map(knownPeers.map(peer => [peer.endpoint, peer.machineUuid]));

		for (const candidate of unique) {
			if (candidate.machineUuid && knownByUuid.has(candidate.machineUuid)) {
				const storedEndpoint = knownByUuid.get(candidate.machineUuid)!;
				candidate.paired = true;
				candidate.pairedMachineUuid = candidate.machineUuid;
				candidate.endpointChanged = storedEndpoint !== candidate.pairingEndpoint;
				if (candidate.endpointChanged && this.#lookup?.refreshPeerEndpoint) {
					const refreshed = await this.#lookup
						.refreshPeerEndpoint(candidate.machineUuid, candidate.pairingEndpoint)
						.catch(() => false);
					if (refreshed) candidate.endpointChanged = false;
				}
			} else if (knownByEndpoint.has(candidate.pairingEndpoint)) {
				candidate.paired = true;
				candidate.pairedMachineUuid = knownByEndpoint.get(candidate.pairingEndpoint);
				candidate.endpointChanged = false;
			} else {
				candidate.paired = false;
				candidate.endpointChanged = false;
			}
		}

		return unique.sort(
			(a, b) => a.displayName.localeCompare(b.displayName) || a.pairingEndpoint.localeCompare(b.pairingEndpoint),
		);
	}
}

/**
 * WAN peer discovery backed by a connected {@link FederationRelayClient}.
 * Returns untrusted candidates registered on the same rendezvous/relay server;
 * pairing still uses `relay:<machineUuid>` + out-of-band fingerprint verification.
 */
export class RelayDiscoveryProvider implements DiscoveryProvider {
	readonly name = "relay" as const;
	readonly #client: FederationRelayClient;

	constructor(client: FederationRelayClient) {
		this.#client = client;
	}

	async discover(options: DiscoverOptions = {}): Promise<DiscoveredPeer[]> {
		if (!this.#client.connected) return [];
		const peers = await this.#client.listPeers(options.timeoutMs ?? DEFAULT_DISCOVER_TIMEOUT_MS);
		const results: DiscoveredPeer[] = [];
		for (const peer of peers) {
			let host = "relay";
			let port = 0;
			let pairingEndpoint = `relay:${peer.machineUuid}`;
			let federationEndpoint = `relay:${peer.machineUuid}`;
			if (peer.listenEndpoint) {
				try {
					const parsed = parseEndpoint(peer.listenEndpoint);
					host = parsed.host;
					port = parsed.port;
					pairingEndpoint = formatEndpoint(parsed);
					federationEndpoint = formatEndpoint(derivedFederationEndpoint(pairingEndpoint));
				} catch {
					// Keep relay:<machineUuid> fallback.
				}
			}
			results.push({
				source: "relay",
				displayName: peer.displayName,
				host,
				port,
				pairingEndpoint,
				federationEndpoint,
				machineUuid: peer.machineUuid,
				seenAt: peer.seenAt,
			});
		}
		return results;
	}
}
