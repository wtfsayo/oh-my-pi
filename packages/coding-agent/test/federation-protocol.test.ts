import { describe, expect, it } from "bun:test";
import {
	canonicalJson,
	derivedFederationEndpoint,
	FEDERATION_PROTOCOL,
	fingerprintsEqual,
	formatEndpoint,
	isWildcardHost,
	PAIR_ERROR,
	pairingCode,
	PairingError,
	pairNonceCommitment,
	parseEndpoint,
	parsePairIdentity,
	parsePairMessage,
	parseStrictJson,
	randomBase64Url,
	sanitizeSafeText,
	type AgentMessage,
	type AgentMessageReceipt,
	type PairIdentity,
	type PairTranscript,
	type Presence,
} from "../src/irc/federation/protocol";
import { envelopeFingerprint } from "../src/irc/federation/identity";

const identity: PairIdentity = {
	machineUuid: Buffer.alloc(16, 1).toString("base64url"),
	displayName: "test-machine",
	listenEndpoint: "127.0.0.1:47831",
	protocolVersion: "omp-federation/1",
	envelopePublicKey: Buffer.alloc(32, 2).toString("base64url"),
	envelopeKeyEpoch: 1,
	transportPublicKey: "public-key-pem",
	transportPublicKeyHash: Buffer.alloc(32, 3).toString("base64url"),
	transportCertificate: "certificate-pem",
	transportCertificateHash: Buffer.alloc(32, 4).toString("base64url"),
	transportKeyEpoch: 1,
	capabilities: ["presence"],
};

/** ESC, newline, CR, NUL, DEL, C1 CSI, line separator, RLO, RLI, ALM: each can forge terminal or UI text. */
const UNSAFE_TEXT = [
	"evil\u001b[31m",
	"two\nlines",
	"cr\rhere",
	"nul\u0000",
	"del\u007f",
	"c1\u009b31m",
	"ls\u2028",
	"rlo\u202egnp.exe",
	"rli\u2067x",
	"alm\u061cx",
];

const presence: Presence = {
	kind: "presence",
	machineUuid: identity.machineUuid,
	bootstrapEpoch: 1,
	presenceSeq: 1,
	sentAt: 1_000,
	expiresAt: 2_000,
	agents: [
		{ instanceId: "instance", agentId: "agent", displayName: "Agent", status: "idle", capabilities: ["presence"] },
	],
	signature: Buffer.alloc(64, 5).toString("base64url"),
};

const message: AgentMessage = {
	kind: "message",
	messageId: Buffer.alloc(16, 6).toString("base64url"),
	senderMachineUuid: identity.machineUuid,
	recipientMachineUuid: Buffer.alloc(16, 7).toString("base64url"),
	from: "main",
	to: "Remote",
	body: "line one\nline two",
	sentAt: 1_000,
	expiresAt: 2_000,
	signature: Buffer.alloc(64, 8).toString("base64url"),
};

const receipt: AgentMessageReceipt = {
	kind: "message_receipt",
	messageId: message.messageId,
	senderMachineUuid: message.senderMachineUuid,
	recipientMachineUuid: message.recipientMachineUuid,
	to: "Remote",
	outcome: "failed",
	error: "handler failed",
	signedAt: 1_500,
	signature: Buffer.alloc(64, 9).toString("base64url"),
};

describe("federation protocol", () => {
	it("rejects duplicate keys, malformed JSON, and trailing values", () => {
		expect(() => parseStrictJson('{"a":1,"a":2}')).toThrow("Duplicate JSON key");
		expect(() => parseStrictJson('{"a":1} trailing')).toThrow();
		expect(() => parseStrictJson('{"a":01}')).toThrow();
		expect(() => parseStrictJson('"\\uD800"')).toThrow("Lone surrogate");
		expect(parseStrictJson('"\\uD83D\\uDE00"')).toBe("😀");
	});

	it("canonicalizes object keys and preserves valid surrogate pairs", () => {
		expect(canonicalJson({ z: 1, a: { b: true, a: null } })).toBe('{"a":{"a":null,"b":true},"z":1}');
		expect(canonicalJson({ text: "😀" })).toBe('{"text":"😀"}');
		expect(() => canonicalJson({ text: "\uD800" })).toThrow("Lone surrogate");
		expect(() => canonicalJson({ "\uD800": true })).toThrow("Invalid JSON object key");
	});

	it("parses IPv4, hostnames, and bracketed IPv6 endpoints", () => {
		expect(parseEndpoint("127.0.0.1:47831")).toEqual({ host: "127.0.0.1", port: 47831 });
		expect(parseEndpoint("[::1]:47831")).toEqual({ host: "::1", port: 47831 });
		expect(formatEndpoint({ host: "::1", port: 47831 })).toBe("[::1]:47831");
		expect(derivedFederationEndpoint("127.0.0.1:47831")).toEqual({ host: "127.0.0.1", port: 47832 });
		expect(() => parseEndpoint("127.0.0.1:0")).toThrow();
		expect(() => parseEndpoint("127.0.0.1:65536")).toThrow();
	});

	it("validates exact message schemas and canonical base64url fields", () => {
		const pairingId = randomBase64Url(16);
		const initiatorNonce = randomBase64Url(16);
		const start = {
			kind: "pair_start" as const,
			pairingId,
			initiatorCommitment: pairNonceCommitment(pairingId, initiatorNonce, identity),
			initiator: identity,
		};
		expect(parsePairMessage(start)).toEqual(start);
		expect(() => parsePairMessage({ ...start, extra: true })).toThrow("Unknown field");
		expect(() => parsePairMessage({ ...start, pairingId: "not+base64url" })).toThrow();
		expect(() => parsePairMessage({ ...start, kind: "presence" })).toThrow();
		// Revealing the nonce early next to the commitment is an unknown field, not a version mismatch.
		expect(() => parsePairMessage({ ...start, initiatorNonce })).toThrow("Unknown field initiatorNonce");
		const frames = [
			{ kind: "pair_response", pairingId, responderNonce: randomBase64Url(16), responder: identity },
			{ kind: "pair_reveal", pairingId, initiatorNonce },
			{
				kind: "pair_reveal_ack",
				pairingId,
				transcriptHash: randomBase64Url(32),
				responderSignature: randomBase64Url(64),
			},
			{
				kind: "pair_cancel",
				pairingId,
				transcriptHash: randomBase64Url(32),
				initiatorSignature: randomBase64Url(64),
			},
		];
		for (const frame of frames) {
			expect<unknown>(parsePairMessage(frame)).toEqual(frame);
			expect(() => parsePairMessage({ ...frame, extra: true })).toThrow("Unknown field");
		}
		expect(() => parsePairMessage({ ...frames[0], initiatorNonce })).toThrow("Unknown field initiatorNonce");
		expect(() => parsePairMessage({ ...frames[1], initiatorNonce: randomBase64Url(32) })).toThrow(
			"Invalid initiatorNonce length",
		);
	});

	it("answers an old-shape pair_start with the stable pairing_version code", () => {
		const old = {
			kind: "pair_start",
			pairingId: randomBase64Url(16),
			initiatorNonce: randomBase64Url(16),
			initiator: identity,
		};
		expect(() => parsePairMessage(old)).toThrow(PairingError);
		expect(() => parsePairMessage(old)).toThrow(expect.objectContaining({ code: PAIR_ERROR.version }));
	});

	it("derives a six-digit pairing code that is stable per transcript and changes with every field", () => {
		const transcript: PairTranscript = {
			protocol: FEDERATION_PROTOCOL,
			kind: "pair-transcript",
			pairingId: randomBase64Url(16),
			initiatorNonce: randomBase64Url(16),
			responderNonce: randomBase64Url(16),
			initiator: identity,
			responder: { ...identity, machineUuid: Buffer.alloc(16, 9).toString("base64url"), displayName: "other" },
		};
		const hash = envelopeFingerprint(transcript);
		const code = pairingCode(hash);
		expect(code).toMatch(/^\d{6}$/);
		expect(pairingCode(hash)).toBe(code);
		// Known answer: SHA-256("omp-federation/1:pair-code\0" || 32 zero bytes), first four bytes big-endian mod 10^6.
		const zeroHash = Buffer.alloc(32).toString("base64url");
		const digest = new Bun.CryptoHasher("sha256")
			.update("omp-federation/1:pair-code\0")
			.update(Buffer.alloc(32))
			.digest();
		expect(pairingCode(zeroHash)).toBe(String(digest.readUInt32BE(0) % 1_000_000).padStart(6, "0"));
		const variants: PairTranscript[] = [
			{ ...transcript, pairingId: randomBase64Url(16) },
			{ ...transcript, initiatorNonce: randomBase64Url(16) },
			{ ...transcript, responderNonce: randomBase64Url(16) },
			{ ...transcript, initiator: { ...transcript.initiator, displayName: "renamed" } },
			{ ...transcript, responder: { ...transcript.responder, listenEndpoint: "127.0.0.1:47900" } },
			{ ...transcript, responder: { ...transcript.responder, envelopePublicKey: randomBase64Url(32) } },
		];
		for (const variant of variants) {
			expect(pairingCode(envelopeFingerprint(variant))).not.toBe(code);
		}
		expect(() => pairingCode("short")).toThrow();
	});

	it("rejects control, line-break, and bidi characters in peer display text", () => {
		const agent = presence.agents[0]!;
		for (const text of UNSAFE_TEXT) {
			expect(() => parsePairIdentity({ ...identity, displayName: text })).toThrow("Invalid displayName");
			for (const field of ["instanceId", "agentId", "displayName", "status"] as const) {
				expect(() => parsePairMessage({ ...presence, agents: [{ ...agent, [field]: text }] })).toThrow(
					`Invalid ${field}`,
				);
			}
			expect(() => parsePairMessage({ ...message, from: text })).toThrow("Invalid message sender");
			expect(() => parsePairMessage({ ...message, to: text })).toThrow("Invalid message recipient");
			expect(() => parsePairMessage({ ...receipt, error: text })).toThrow("Invalid receipt error");
			expect(() => parsePairMessage({ kind: "pair_error", code: "rejected", message: text })).toThrow(
				"Invalid error message",
			);
			expect(() => parsePairMessage({ kind: "pair_error", code: text, message: "rejected" })).toThrow(
				"Invalid error code",
			);
		}
		expect(() => parsePairIdentity({ ...identity, displayName: "   " })).toThrow("Invalid displayName");
		// Message bodies are free-form multiline text.
		expect(parsePairMessage(message)).toEqual(message);
		expect(parsePairMessage(presence)).toEqual(presence);
		expect(parsePairMessage(receipt)).toEqual(receipt);
		expect(parsePairIdentity({ ...identity, displayName: "Büro 😀 machine" }).displayName).toBe("Büro 😀 machine");
	});

	it("sanitizes local error text into a value the peer parser accepts", () => {
		const error = sanitizeSafeText(`line one\nline two\u001b[0m\u202e ${"x".repeat(600)}`, 512);
		expect(parsePairMessage({ ...receipt, error })).toMatchObject({ error });
		expect(error.length).toBeLessThanOrEqual(512);
		expect(error.startsWith("line one line two [0m")).toBeTrue();
		// A cut through a surrogate pair must not leave a lone surrogate behind.
		const emoji = sanitizeSafeText(`${"a".repeat(511)}😀`, 512);
		expect(emoji).toBe("a".repeat(511));
		expect(sanitizeSafeText("\n\u001b\u202e", 512)).toBe("");
	});

	it("rejects wildcard, zero, and last-port advertised endpoints", () => {
		for (const host of [
			"0.0.0.0",
			"::",
			"::0",
			"::0000",
			"0:0:0:0:0:0:0:0",
			"0000:0000:0000:0000:0000:0000:0000:0000",
			"*",
			"",
			"0",
			"::ffff:0.0.0.0",
		]) {
			expect(isWildcardHost(host)).toBeTrue();
		}
		for (const host of ["127.0.0.1", "::1", "192.168.1.20", "fd00::1", "studio.local"]) {
			expect(isWildcardHost(host)).toBeFalse();
		}
		for (const listenEndpoint of [
			"0.0.0.0:47831",
			"[::]:47831",
			"[0:0:0:0:0:0:0:0]:47831",
			"127.0.0.1:0",
			"127.0.0.1:65535",
		]) {
			expect(() => parsePairIdentity({ ...identity, listenEndpoint })).toThrow();
			expect(() =>
				parsePairMessage({
					kind: "pair_start",
					pairingId: randomBase64Url(16),
					initiatorCommitment: randomBase64Url(32),
					initiator: { ...identity, listenEndpoint },
				}),
			).toThrow();
		}
		expect(parsePairIdentity({ ...identity, listenEndpoint: "[::1]:65534" }).listenEndpoint).toBe("[::1]:65534");
	});

	it("compares only canonical 256-bit fingerprints", () => {
		const fingerprint = Buffer.alloc(32, 7).toString("base64url");
		expect(fingerprintsEqual(fingerprint, fingerprint)).toBeTrue();
		expect(fingerprintsEqual(fingerprint, Buffer.alloc(32, 8).toString("base64url"))).toBeFalse();
		expect(() => fingerprintsEqual("short", fingerprint)).toThrow();
	});
});
