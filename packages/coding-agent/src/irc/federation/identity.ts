import {
	createHash,
	createPrivateKey,
	createPublicKey,
	generateKeyPairSync,
	randomBytes,
	sign as cryptoSign,
	verify as cryptoVerify,
	X509Certificate,
	type KeyObject,
} from "node:crypto";
import * as os from "node:os";
import * as path from "node:path";
import * as fs from "node:fs/promises";
import { withFileLock } from "@oh-my-pi/pi-utils";
import {
	canonicalJson,
	DOMAINS,
	hasDisallowedControlChars,
	type Capability,
	type PairIdentity,
	type PairTranscript,
} from "./protocol";
import { ensurePrivateDirectory, readJsonFile, writeJsonAtomic } from "./persistence";

const IDENTITY_VERSION = 1;
const DEFAULT_VAULT_SERVICE = "sh.omp.agent";
const DEFAULT_VAULT_NAME = "federation-identity-v1";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const MAX_DISPLAY_NAME_LENGTH = 128;

export interface IdentityMaterial {
	version: typeof IDENTITY_VERSION;
	machineUuid: string;
	displayName: string;
	listenEndpoint: string;
	envelopePrivateKeyPem: string;
	envelopePublicKey: string;
	envelopeKeyEpoch: number;
	transportPrivateKeyPem: string;
	transportPublicKey: string;
	transportPublicKeyHash: string;
	transportCertificate: string;
	transportCertificateHash: string;
	transportKeyEpoch: number;
	capabilities: Capability[];
}

export interface IdentityOptions {
	stateDir: string;
	listenEndpoint: string;
	displayName: string;
	capabilities?: Capability[];
	/** Explicit owner-only file containing the complete identity. Never use the real vault in tests. */
	identityFile?: string;
	vaultService?: string;
	vaultName?: string;
}

interface PublicIdentityRecord {
	version: typeof IDENTITY_VERSION;
	machineUuid: string;
	displayName: string;
	listenEndpoint: string;
	envelopePublicKey: string;
	envelopeKeyEpoch: number;
	transportPublicKey: string;
	transportPublicKeyHash: string;
	transportCertificate: string;
	transportCertificateHash: string;
	transportKeyEpoch: number;
	capabilities: Capability[];
}

interface PrivateIdentityRecord {
	version: typeof IDENTITY_VERSION;
	machineUuid: string;
	envelopePrivateKeyPem: string;
	transportPrivateKeyPem: string;
}

function base64Url(data: Uint8Array): string {
	return Buffer.from(data).toString("base64url");
}

function sha256(data: Uint8Array): Buffer {
	return createHash("sha256").update(data).digest();
}

function publicKeyFromRaw(raw: string): KeyObject {
	const decoded = Buffer.from(raw, "base64url");
	if (decoded.length !== 32 || decoded.toString("base64url") !== raw) throw new Error("Invalid Ed25519 public key");
	return createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, decoded]), format: "der", type: "spki" });
}

function rawPublicKey(publicKey: KeyObject): string {
	const jwk = publicKey.export({ format: "jwk" }) as unknown as { x?: unknown };
	if (typeof jwk.x !== "string") throw new Error("Could not export Ed25519 public key");
	const decoded = Buffer.from(jwk.x, "base64url");
	if (decoded.length !== 32) throw new Error("Unexpected Ed25519 public key length");
	return decoded.toString("base64url");
}

export function envelopeFingerprint(transcript: PairTranscript): string {
	return base64Url(sha256(Buffer.concat([Buffer.from(DOMAINS.fingerprint), Buffer.from(canonicalJson(transcript))])));
}

export function signEnvelope(privateKeyPem: string, domain: string, value: unknown): string {
	const privateKey = createPrivateKey(privateKeyPem);
	const payload = Buffer.concat([Buffer.from(domain), Buffer.from(canonicalJson(value))]);
	return base64Url(cryptoSign(null, payload, privateKey));
}

export function verifyEnvelope(publicKeyRaw: string, domain: string, value: unknown, signature: string): boolean {
	try {
		const payload = Buffer.concat([Buffer.from(domain), Buffer.from(canonicalJson(value))]);
		const signatureBytes = Buffer.from(signature, "base64url");
		return (
			signatureBytes.length === 64 &&
			signatureBytes.toString("base64url") === signature &&
			cryptoVerify(null, payload, publicKeyFromRaw(publicKeyRaw), signatureBytes)
		);
	} catch {
		return false;
	}
}

export function publicIdentity(material: IdentityMaterial): PairIdentity {
	return {
		machineUuid: material.machineUuid,
		displayName: material.displayName,
		listenEndpoint: material.listenEndpoint,
		protocolVersion: "omp-federation/1",
		envelopePublicKey: material.envelopePublicKey,
		envelopeKeyEpoch: material.envelopeKeyEpoch,
		transportPublicKey: material.transportPublicKey,
		transportPublicKeyHash: material.transportPublicKeyHash,
		transportCertificate: material.transportCertificate,
		transportCertificateHash: material.transportCertificateHash,
		transportKeyEpoch: material.transportKeyEpoch,
		capabilities: [...material.capabilities],
	};
}

async function runOpenSsl(args: string[], input?: Uint8Array): Promise<Buffer> {
	const child = Bun.spawn(["openssl", ...args], {
		stdin: input ? "pipe" : "ignore",
		stdout: "pipe",
		stderr: "pipe",
	});
	if (input) {
		if (!child.stdin) throw new Error("Could not open openssl stdin");
		child.stdin.write(input);
		child.stdin.end();
	}
	const [stdout, stderr, exitCode] = await Promise.all([
		new Response(child.stdout).arrayBuffer(),
		new Response(child.stderr).text(),
		child.exited,
	]);
	if (exitCode !== 0) throw new Error(`openssl ${args[0]} failed: ${stderr.trim()}`);
	return Buffer.from(stdout);
}

async function generateTransportIdentity(): Promise<{
	privateKeyPem: string;
	publicKeyPem: string;
	publicKeyHash: string;
	certificatePem: string;
	certificateHash: string;
}> {
	const directory = await fs.mkdtemp(path.join(os.tmpdir(), "omp-federation-openssl-"));
	await fs.chmod(directory, 0o700);
	const keyPath = path.join(directory, "transport-key.pem");
	const certificatePath = path.join(directory, "transport-cert.pem");
	try {
		await runOpenSsl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", keyPath]);
		await fs.chmod(keyPath, 0o600);
		await runOpenSsl([
			"req",
			"-new",
			"-x509",
			"-sha256",
			"-days",
			"3650",
			"-subj",
			"/CN=omp-federation",
			"-key",
			keyPath,
			"-out",
			certificatePath,
		]);
		const privateKeyPem = await fs.readFile(keyPath, "utf8");
		const certificatePem = await fs.readFile(certificatePath, "utf8");
		const publicKeyPem = (await runOpenSsl(["x509", "-in", certificatePath, "-pubkey", "-noout"])).toString("utf8");
		const certificateDer = await runOpenSsl(["x509", "-in", certificatePath, "-outform", "DER"]);
		const publicKeyDer = await runOpenSsl(["pkey", "-pubin", "-outform", "DER"], Buffer.from(publicKeyPem));
		return {
			privateKeyPem,
			publicKeyPem,
			publicKeyHash: base64Url(sha256(publicKeyDer)),
			certificatePem,
			certificateHash: base64Url(sha256(certificateDer)),
		};
	} finally {
		await fs.rm(directory, { recursive: true, force: true });
	}
}

async function generateIdentity(options: IdentityOptions): Promise<IdentityMaterial> {
	const { privateKey, publicKey } = generateKeyPairSync("ed25519");
	const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
	const envelopePublicKey = rawPublicKey(publicKey);
	const transport = await generateTransportIdentity();
	return {
		version: IDENTITY_VERSION,
		machineUuid: base64Url(randomBytes(16)),
		displayName: options.displayName,
		listenEndpoint: options.listenEndpoint,
		envelopePrivateKeyPem: privateKeyPem,
		envelopePublicKey,
		envelopeKeyEpoch: 1,
		transportPrivateKeyPem: transport.privateKeyPem,
		transportPublicKey: transport.publicKeyPem,
		transportPublicKeyHash: transport.publicKeyHash,
		transportCertificate: transport.certificatePem,
		transportCertificateHash: transport.certificateHash,
		transportKeyEpoch: 1,
		capabilities: options.capabilities ?? ["presence", "message", "revive"],
	};
}

function publicRecord(material: IdentityMaterial): PublicIdentityRecord {
	return {
		version: IDENTITY_VERSION,
		machineUuid: material.machineUuid,
		displayName: material.displayName,
		listenEndpoint: material.listenEndpoint,
		envelopePublicKey: material.envelopePublicKey,
		envelopeKeyEpoch: material.envelopeKeyEpoch,
		transportPublicKey: material.transportPublicKey,
		transportPublicKeyHash: material.transportPublicKeyHash,
		transportCertificate: material.transportCertificate,
		transportCertificateHash: material.transportCertificateHash,
		transportKeyEpoch: material.transportKeyEpoch,
		capabilities: material.capabilities,
	};
}

function privateRecord(material: IdentityMaterial): PrivateIdentityRecord {
	return {
		version: IDENTITY_VERSION,
		machineUuid: material.machineUuid,
		envelopePrivateKeyPem: material.envelopePrivateKeyPem,
		transportPrivateKeyPem: material.transportPrivateKeyPem,
	};
}

function combine(publicRecordValue: PublicIdentityRecord, privateRecordValue: PrivateIdentityRecord): IdentityMaterial {
	if (
		publicRecordValue.version !== IDENTITY_VERSION ||
		privateRecordValue.version !== IDENTITY_VERSION ||
		publicRecordValue.machineUuid !== privateRecordValue.machineUuid
	) {
		throw new Error("Federation identity metadata and private key do not match");
	}
	return { ...publicRecordValue, ...privateRecordValue };
}

export function validateIdentity(material: IdentityMaterial): void {
	if (material.version !== IDENTITY_VERSION) throw new Error("Unsupported federation identity version");
	if (
		typeof material.displayName !== "string" ||
		!material.displayName.trim() ||
		material.displayName.length > MAX_DISPLAY_NAME_LENGTH ||
		hasDisallowedControlChars(material.displayName)
	) {
		throw new Error(
			`Federation display name must be 1-${MAX_DISPLAY_NAME_LENGTH} characters without control or bidi characters`,
		);
	}
	const envelopePrivate = createPrivateKey(material.envelopePrivateKeyPem);
	const derivedEnvelopePublic = rawPublicKey(createPublicKey(envelopePrivate));
	if (derivedEnvelopePublic !== material.envelopePublicKey) throw new Error("Envelope private/public key mismatch");
	const transportPrivate = createPrivateKey(material.transportPrivateKeyPem);
	const derivedTransportPublic = createPublicKey(transportPrivate).export({ type: "spki", format: "der" });
	if (base64Url(sha256(derivedTransportPublic)) !== material.transportPublicKeyHash) {
		throw new Error("Transport private/public key mismatch");
	}
	const certificatePublic = createPublicKey(material.transportPublicKey).export({ type: "spki", format: "der" });
	if (base64Url(sha256(certificatePublic)) !== material.transportPublicKeyHash) {
		throw new Error("Transport certificate public key mismatch");
	}
	let certificate: X509Certificate;
	try {
		certificate = new X509Certificate(material.transportCertificate);
	} catch {
		throw new Error("Invalid transport certificate");
	}
	const certifiedPublicKey = certificate.publicKey.export({ type: "spki", format: "der" });
	if (base64Url(sha256(certifiedPublicKey)) !== material.transportPublicKeyHash) {
		throw new Error("Transport certificate does not match the certified public key");
	}
	if (base64Url(sha256(certificate.raw)) !== material.transportCertificateHash) {
		throw new Error("Transport certificate hash mismatch");
	}
	if (Buffer.from(material.machineUuid, "base64url").length !== 16) throw new Error("Invalid machine UUID");
	if (!material.listenEndpoint || !material.transportCertificate || !material.transportCertificateHash) {
		throw new Error("Incomplete federation identity");
	}
}

/**
 * `Bun.secrets` reports a macOS Keychain that is locked or may not show its
 * password prompt, which is what an SSH session gets, as errSecInteractionNotAllowed
 * or errSecInteractionRequired; every other vault failure keeps its own text.
 */
function vaultError(error: unknown, message: string): Error {
	const code = error instanceof Error ? (error as NodeJS.ErrnoException).code : undefined;
	if (code === "ERR_SECRETS_INTERACTION_NOT_ALLOWED" || code === "ERR_SECRETS_INTERACTION_REQUIRED") {
		return new Error(
			"The macOS Keychain is locked or cannot ask for its password in this session (as over SSH). Unlock it with `security unlock-keychain`, or start federation with `--identity-file <path>` to keep the machine identity in a private file.",
			{ cause: error },
		);
	}
	return new Error(`${message} (${String(error)})`, { cause: error });
}

async function readVault(entry: { service: string; name: string }): Promise<string | null> {
	try {
		return await Bun.secrets.get(entry);
	} catch (error) {
		throw vaultError(error, "OS credential vault is unavailable; use an explicit identityFile for isolated runs");
	}
}

async function writeVault(entry: { service: string; name: string }, value: string): Promise<void> {
	let stored: string | null;
	try {
		await Bun.secrets.set({ ...entry, value });
		stored = await Bun.secrets.get(entry);
	} catch (error) {
		throw vaultError(error, "Could not store federation identity in the OS credential vault");
	}
	if (stored !== value) throw new Error("OS credential vault did not return the stored federation identity");
}

/** Derive a deterministic vault entry name scoped to one state directory so parallel installs do not collide. */
export async function defaultVaultNameForStateDir(stateDir: string): Promise<string> {
	const directory = path.join(stateDir, "federation");
	const resolved = await fs.realpath(directory).catch(() => path.resolve(directory));
	return `${DEFAULT_VAULT_NAME}:${base64Url(sha256(Buffer.from(resolved, "utf8"))).slice(0, 16)}`;
}

/** Load or create the machine identity. Vault is the default; identityFile is an explicit isolated alternative. */
export async function loadOrCreateIdentity(options: IdentityOptions): Promise<IdentityMaterial> {
	const directory = path.join(options.stateDir, "federation");
	await ensurePrivateDirectory(directory);
	const metadataPath = path.join(directory, "identity.json");
	const service = options.vaultService ?? DEFAULT_VAULT_SERVICE;
	const vaultEntry = {
		service,
		name: options.vaultName ?? (await defaultVaultNameForStateDir(options.stateDir)),
	};
	return withFileLock(path.join(directory, "identity"), async () => {
		if (options.identityFile) {
			const existing = await readJsonFile<IdentityMaterial>(options.identityFile);
			if (existing) {
				validateIdentity(existing);
				return existing;
			}
			const created = await generateIdentity(options);
			validateIdentity(created);
			await writeJsonAtomic(options.identityFile, created);
			return created;
		}
		const metadata = await readJsonFile<PublicIdentityRecord>(metadataPath);
		let privateValue = await readVault(vaultEntry);
		if (metadata && !privateValue && !options.vaultName) {
			const legacy = await readVault({ service, name: DEFAULT_VAULT_NAME });
			if (legacy) {
				const parsedLegacy = JSON.parse(legacy) as PrivateIdentityRecord;
				if (parsedLegacy.machineUuid === metadata.machineUuid) {
					privateValue = legacy;
				}
			}
		}
		if (metadata && privateValue) {
			const material = combine(metadata, JSON.parse(privateValue) as PrivateIdentityRecord);
			validateIdentity(material);
			return material;
		}
		if (metadata || privateValue) throw new Error("Incomplete federation identity; refusing to overwrite it");
		const created = await generateIdentity(options);
		validateIdentity(created);
		await writeVault(vaultEntry, JSON.stringify(privateRecord(created)));
		await writeJsonAtomic(metadataPath, publicRecord(created));
		return created;
	});
}

/** Update only public, non-key identity fields after a restart or explicit reconfiguration. */
export async function updatePublicIdentity(
	options: IdentityOptions,
	material: IdentityMaterial,
): Promise<IdentityMaterial> {
	const updated: IdentityMaterial = {
		...material,
		displayName: options.displayName,
		listenEndpoint: options.listenEndpoint,
		capabilities: options.capabilities ?? material.capabilities,
	};
	validateIdentity(updated);
	if (options.identityFile) {
		await writeJsonAtomic(options.identityFile, updated);
		return updated;
	}
	await writeJsonAtomic(path.join(options.stateDir, "federation", "identity.json"), publicRecord(updated));
	return updated;
}

/** Create a throwaway identity without reading or writing any user vault. */
export async function createEphemeralIdentity(
	options: Omit<IdentityOptions, "stateDir" | "identityFile">,
): Promise<IdentityMaterial> {
	const directory = await fs.mkdtemp(path.join(os.tmpdir(), "omp-federation-identity-"));
	try {
		return await loadOrCreateIdentity({
			...options,
			stateDir: directory,
			identityFile: path.join(directory, "identity.json"),
		});
	} finally {
		// The returned material is in memory; callers that need persistence use loadOrCreateIdentity directly.
		await fs.rm(directory, { recursive: true, force: true });
	}
}

/** Hash a canonical protocol value with an explicit domain separator. */
export function domainHash(domain: string, value: unknown): string {
	return base64Url(sha256(Buffer.concat([Buffer.from(domain), Buffer.from(canonicalJson(value))])));
}

export function transportChallenge(): string {
	return base64Url(randomBytes(16));
}
