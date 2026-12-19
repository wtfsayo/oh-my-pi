import { describe, expect, it } from "bun:test";
import {
	canonicalJson,
	derivedFederationEndpoint,
	fingerprintsEqual,
	formatEndpoint,
	parseEndpoint,
	parsePairMessage,
	parseStrictJson,
	randomBase64Url,
	type PairIdentity,
} from "../src/irc/federation/protocol";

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
		const start = {
			kind: "pair_start" as const,
			pairingId: randomBase64Url(16),
			initiatorNonce: randomBase64Url(16),
			initiator: identity,
		};
		expect(parsePairMessage(start)).toEqual(start);
		expect(() => parsePairMessage({ ...start, extra: true })).toThrow("Unknown field");
		expect(() => parsePairMessage({ ...start, pairingId: "not+base64url" })).toThrow();
		expect(() => parsePairMessage({ ...start, kind: "presence" })).toThrow();
	});

	it("compares only canonical 256-bit fingerprints", () => {
		const fingerprint = Buffer.alloc(32, 7).toString("base64url");
		expect(fingerprintsEqual(fingerprint, fingerprint)).toBeTrue();
		expect(fingerprintsEqual(fingerprint, Buffer.alloc(32, 8).toString("base64url"))).toBeFalse();
		expect(() => fingerprintsEqual("short", fingerprint)).toThrow();
	});
});
