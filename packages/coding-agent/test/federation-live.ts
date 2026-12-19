/**
 * Manual two-machine federation/A2A smoke test. SSH carries only harness
 * commands. Agent messages use the real federation mTLS service and IrcBus.
 * With --llm, each machine generates replies using its own OpenCode Go
 * credential; no credential is copied or included in harness messages.
 *
 * Controller mode needs the remote checkout over SSH:
 *   --ssh-target <user@host>  (or OMP_FEDERATION_SSH_TARGET)
 *   --remote-dir <path>       (or OMP_FEDERATION_REMOTE_DIR), the remote repository root
 *   --remote-bun <command>    (or OMP_FEDERATION_REMOTE_BUN), default "bun"
 *   --remote-name <name>      remote node display name, default "remote"
 */
import * as fs from "node:fs/promises";
import { isIP } from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { createInterface } from "node:readline";
import { completeSimple, type Api, type AuthStorage, type Message, type Model } from "@oh-my-pi/pi-ai";
import { buildModel } from "@oh-my-pi/pi-catalog/build";
import { getBundledModel } from "@oh-my-pi/pi-catalog/models";
import { opencodeGoModelManagerOptions } from "@oh-my-pi/pi-catalog/provider-models/openai-compat";
import { prompt } from "@oh-my-pi/pi-utils";
import { ModelRegistry } from "../src/config/model-registry";
import liveOpeningPrompt from "./fixtures/federation-live-opening.md" with { type: "text" };
import liveSystemPrompt from "./fixtures/federation-live-system.md" with { type: "text" };
import { IrcBus } from "../src/irc/bus";
import type { IrcMessage } from "../src/irc/irc-types";
import { loadOrCreateIdentity, type IdentityMaterial } from "../src/irc/federation/identity";
import { formatEndpoint } from "../src/irc/federation/protocol";
import type { PendingApproval } from "../src/irc/federation/service";
import { FederationService } from "../src/irc/federation/service";
import { discoverSessionAuthStorage } from "../src/session/auth-broker-config";
import { AgentRegistry } from "../src/registry/agent-registry";

interface GenerationRecord {
	model: string;
	stopReason: string;
	text: string;
	inputTokens: number;
	outputTokens: number;
	reasoningTokens: number;
	cost: number;
	deliveryOutcome?: string;
}

interface LiveNode {
	directory: string;
	identity: IdentityMaterial;
	service: FederationService;
	received: IrcMessage[];
	broker: OpenCodeBroker | undefined;
}

interface LiveNodeOptions {
	modelId?: string;
	replies?: number;
	tag?: string;
}

class OpenCodeBroker {
	readonly generations: GenerationRecord[] = [];
	readonly modelId: string;
	readonly #auth: AuthStorage;
	readonly #registry: ModelRegistry;
	readonly #model: Model<Api>;
	readonly #systemPrompt: string;
	readonly #sessionId = crypto.randomUUID();
	readonly #history: Message[] = [];

	constructor(auth: AuthStorage, registry: ModelRegistry, model: Model<Api>, systemPrompt: string) {
		this.#auth = auth;
		this.#registry = registry;
		this.#model = model;
		this.#systemPrompt = systemPrompt;
		this.modelId = model.id;
	}

	static async create(name: string, modelId: string, tag: string): Promise<OpenCodeBroker> {
		const auth = await discoverSessionAuthStorage();
		try {
			const registry = new ModelRegistry(auth);
			const bundled = getBundledModel("opencode-go", modelId);
			if (!bundled) throw new Error(`${modelId} is not in the bundled catalog`);
			const apiKey = await registry.getApiKey(bundled, crypto.randomUUID());
			if (!apiKey) throw new Error(`No OpenCode Go credential on ${name}`);
			const specs = (await opencodeGoModelManagerOptions({ apiKey }).fetchDynamicModels?.()) ?? [];
			const spec = specs.find(candidate => candidate.id === modelId);
			if (!spec) throw new Error(`${modelId} is not included in the OpenCode Go account on ${name}`);
			const model = buildModel(spec);
			const systemPrompt = prompt.render(liveSystemPrompt, { name, modelId, tag });
			return new OpenCodeBroker(auth, registry, model, systemPrompt);
		} catch (error) {
			auth.close();
			throw error;
		}
	}

	async generate(userText: string): Promise<GenerationRecord> {
		this.#history.push({ role: "user", content: userText, timestamp: Date.now() });
		const response = await completeSimple(
			this.#model,
			{ systemPrompt: [this.#systemPrompt], messages: [...this.#history] },
			{
				apiKey: this.#registry.resolver(this.#model, this.#sessionId),
				sessionId: this.#sessionId,
				disableReasoning: true,
				toolChoice: "none",
				textToolCalls: false,
				temperature: 0.4,
				signal: AbortSignal.timeout(60_000),
			},
		);
		const text = response.content
			.flatMap(block => (block.type === "text" ? [block.text] : []))
			.join("")
			.trim();
		const record: GenerationRecord = {
			model: this.modelId,
			stopReason: response.stopReason,
			text,
			inputTokens: response.usage.input,
			outputTokens: response.usage.output,
			reasoningTokens: response.usage.reasoningTokens ?? 0,
			cost: response.usage.cost?.total ?? 0,
		};
		this.generations.push(record);
		if (response.stopReason === "error")
			throw new Error(response.errorMessage ?? `${this.modelId} generation failed`);
		if (!text) throw new Error(`${this.modelId} returned no text`);
		this.#history.push(response);
		return record;
	}

	close(): void {
		this.#auth.close();
	}
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requiredString(value: unknown, field: string): string {
	if (typeof value !== "string" || !value) throw new Error(`Missing ${field}`);
	return value;
}

interface RemoteOptions {
	sshTarget: string;
	directory: string;
	bun: string;
	name: string;
}

function shellQuote(value: string): string {
	return `'${value.replaceAll("'", `'\\''`)}'`;
}

/** Hosts are interpolated into listen endpoints and an SSH command; only literal IPs are accepted. */
function validateHost(host: string): string {
	if (isIP(host) === 0) {
		throw new Error(`Invalid host ${JSON.stringify(host)}; expected a literal IPv4 or IPv6 address`);
	}
	return host;
}

async function startLiveNode(name: string, host: string, options: LiveNodeOptions = {}): Promise<LiveNode> {
	if (!/^[A-Za-z0-9._-]+$/.test(name)) throw new Error("Node name must be alphanumeric");
	const listenHost = validateHost(host);
	const replies = options.replies ?? 0;
	if (!Number.isInteger(replies) || replies < 0 || replies > 2)
		throw new Error("Replies must be an integer from 0 to 2");
	const directory = await fs.mkdtemp(path.join(os.tmpdir(), `omp-federation-live-${name}-`));
	const broker = options.modelId ? await OpenCodeBroker.create(name, options.modelId, options.tag ?? name) : undefined;
	let remainingReplies = replies;
	let service: FederationService | undefined;
	try {
		const identity = await loadOrCreateIdentity({
			stateDir: directory,
			identityFile: path.join(directory, "identity.json"),
			listenEndpoint: formatEndpoint({ host: listenHost, port: 0 }),
			displayName: name,
		});
		const received: IrcMessage[] = [];
		const registry = new AgentRegistry();
		registry.register({ id: "LiveRemote", displayName: "LiveRemote", kind: "sub", session: null, status: "running" });
		const bus = new IrcBus(registry);
		bus.attachReceiver("LiveRemote", message => {
			received.push(message);
		});
		service = await FederationService.create({
			stateDir: directory,
			identity,
			agents: () => [
				{
					instanceId: "live-instance",
					agentId: "LiveRemote",
					displayName: `${name}-agent`,
					status: "idle",
					capabilities: ["presence", "message"],
				},
			],
			messageHandler: async incoming => {
				const receipt = await bus.send({
					from: `${incoming.senderMachineUuid}/${incoming.from}`,
					to: incoming.to,
					body: incoming.body,
					localOnly: true,
				});
				if (receipt.outcome === "failed" || !broker || remainingReplies <= 0 || !service) return receipt;
				remainingReplies--;
				try {
					const generated = await broker.generate(incoming.body);
					const reply = await service.sendMessage(
						incoming.senderMachineUuid,
						incoming.from,
						"LiveRemote",
						generated.text,
					);
					generated.deliveryOutcome = reply.outcome;
					if (reply.outcome === "failed") throw new Error(reply.error ?? "Model reply delivery failed");
					return receipt;
				} catch (error) {
					return { outcome: "failed", error: `Model reply failed: ${errorMessage(error)}` };
				}
			},
		});
		await service.start();
		return { directory, identity, service, received, broker };
	} catch (error) {
		broker?.close();
		await service?.stop();
		await fs.rm(directory, { recursive: true, force: true });
		throw error;
	}
}

async function executeNodeCommand(node: LiveNode, command: Record<string, unknown>): Promise<unknown> {
	switch (command.op) {
		case "window":
			return node.service.openPairingWindow();
		case "pending":
			return node.service.listPending();
		case "approve":
			return node.service.approve(
				requiredString(command.pairingId, "pairingId"),
				requiredString(command.fingerprint, "fingerprint"),
			);
		case "acl": {
			if (typeof command.message !== "boolean") throw new Error("Missing message ACL");
			await node.service.setPeerAcl(requiredString(command.machineUuid, "machineUuid"), {
				message: command.message,
			});
			return node.service.getRoster();
		}
		case "send":
			return node.service.sendMessage(
				requiredString(command.machineUuid, "machineUuid"),
				requiredString(command.to, "to"),
				requiredString(command.from, "from"),
				requiredString(command.body, "body"),
			);
		case "received":
			return node.received;
		case "generations":
			return node.broker?.generations ?? [];
		case "roster":
			return node.service.getRoster();
		case "stop":
			return { stopping: true };
		default:
			throw new Error(`Unknown live harness operation ${String(command.op)}`);
	}
}

async function runNode(host: string, name: string, options: LiveNodeOptions): Promise<void> {
	const node = await startLiveNode(name, host, options);
	const write = (value: unknown): void => {
		process.stdout.write(`${JSON.stringify(value)}\n`);
	};
	write({
		type: "ready",
		machineUuid: node.identity.machineUuid,
		pairingEndpoint: node.service.pairingEndpoint,
		federationEndpoint: node.service.federationEndpoint,
		model: node.broker?.modelId,
	});
	const lines = createInterface({ input: process.stdin });
	try {
		for await (const line of lines) {
			if (!line.trim()) continue;
			try {
				const command: unknown = JSON.parse(line);
				if (!isRecord(command)) throw new Error("Harness command must be an object");
				const result = await executeNodeCommand(node, command);
				write({ type: "result", result });
				if (command.op === "stop") break;
			} catch (error) {
				write({ type: "error", error: errorMessage(error) });
			}
		}
	} finally {
		await node.service.stop();
		node.broker?.close();
		await fs.rm(node.directory, { recursive: true, force: true });
	}
}

async function runController(
	localHost: string,
	remoteHost: string,
	llm: boolean,
	localModelId: string,
	remoteModelId: string,
	remoteOptions: RemoteOptions,
): Promise<void> {
	if (llm && ![localModelId, remoteModelId].every(id => /^[A-Za-z0-9._-]+$/.test(id))) {
		throw new Error("--llm requires valid --local-model and --remote-model ids");
	}
	// The SSH target is an ssh argument and the rest is interpolated into the remote shell command.
	if (!/^[A-Za-z0-9._@:-]+$/.test(remoteOptions.sshTarget) || remoteOptions.sshTarget.startsWith("-")) {
		throw new Error("--ssh-target (or OMP_FEDERATION_SSH_TARGET) must be a plain [user@]host");
	}
	if (!remoteOptions.directory) throw new Error("--remote-dir (or OMP_FEDERATION_REMOTE_DIR) is required");
	if (!remoteOptions.bun) throw new Error("--remote-bun must not be empty");
	if (!/^[A-Za-z0-9._-]+$/.test(remoteOptions.name)) throw new Error("--remote-name must be alphanumeric");
	// remoteHost is interpolated into the SSH command below; validate both hosts as literal IPs.
	validateHost(localHost);
	validateHost(remoteHost);
	const tag = crypto.randomUUID();
	const local = await startLiveNode("local", localHost, llm ? { modelId: localModelId, replies: 1, tag } : {});
	let remote: Bun.PipedSubprocess | undefined;
	let remoteStderr: Promise<string> | undefined;
	try {
		const llmArguments = llm ? ` --model ${remoteModelId} --replies 2 --tag ${tag}` : "";
		const remoteCommand = `cd ${shellQuote(remoteOptions.directory)} && ${shellQuote(remoteOptions.bun)} packages/coding-agent/test/federation-live.ts --node --host ${remoteHost} --name ${remoteOptions.name}${llmArguments}`;
		remote = Bun.spawn(["ssh", "--", remoteOptions.sshTarget, remoteCommand], {
			stdin: "pipe",
			stdout: "pipe",
			stderr: "pipe",
		});
		if (!remote.stdin || !remote.stdout || !remote.stderr) throw new Error("Could not open SSH harness streams");
		remoteStderr = new Response(remote.stderr).text();
		const reader = remote.stdout.getReader();
		const decoder = new TextDecoder();
		let buffered = "";
		const nextMessage = async (): Promise<Record<string, unknown>> => {
			for (;;) {
				const newline = buffered.indexOf("\n");
				if (newline >= 0) {
					const line = buffered.slice(0, newline);
					buffered = buffered.slice(newline + 1);
					if (!line.trim()) continue;
					const parsed: unknown = JSON.parse(line);
					if (!isRecord(parsed)) throw new Error("Invalid harness response");
					return parsed;
				}
				const chunk = await reader.read();
				if (chunk.done) throw new Error(`SSH harness closed (${await remoteStderr})`);
				buffered += decoder.decode(chunk.value, { stream: true });
			}
		};
		const callRemote = async (command: Record<string, unknown>): Promise<unknown> => {
			const responsePromise = nextMessage();
			remote!.stdin!.write(`${JSON.stringify(command)}\n`);
			const response = await responsePromise;
			if (response.type === "error") throw new Error(requiredString(response.error, "remote error"));
			return response.result;
		};
		const ready = await nextMessage();
		if (ready.type !== "ready") throw new Error("Remote harness did not start");
		const remoteMachineUuid = requiredString(ready.machineUuid, "remote machineUuid");
		const remotePairingEndpoint = requiredString(ready.pairingEndpoint, "remote pairingEndpoint");
		await callRemote({ op: "window" });
		const pending = await local.service.requestPair(remotePairingEndpoint);
		const remotePending = (await callRemote({ op: "pending" })) as PendingApproval[];
		const responderPending = remotePending.find(item => item.pairingId === pending.pairingId);
		if (!responderPending || responderPending.fingerprint !== pending.fingerprint) {
			throw new Error("Live fingerprint mismatch");
		}
		await local.service.approve(pending.pairingId, pending.fingerprint);
		await callRemote({ op: "approve", pairingId: pending.pairingId, fingerprint: pending.fingerprint });
		await local.service.confirmPair(pending.pairingId);
		await local.service.setPeerAcl(remoteMachineUuid, { message: true });
		await callRemote({ op: "acl", machineUuid: local.identity.machineUuid, message: true });
		if (llm) {
			if (!local.broker) throw new Error("Local model broker is missing");
			const opening = await local.broker.generate(prompt.render(liveOpeningPrompt, { tag }));
			const openingReceipt = await local.service.sendMessage(
				remoteMachineUuid,
				"LiveRemote",
				"LiveRemote",
				opening.text,
			);
			opening.deliveryOutcome = openingReceipt.outcome;
			if (openingReceipt.outcome === "failed")
				throw new Error(openingReceipt.error ?? "Opening model message failed");
			const deadline = Date.now() + 120_000;
			let remoteReceived = (await callRemote({ op: "received" })) as IrcMessage[];
			while (local.received.length < 2 || remoteReceived.length < 2) {
				if (Date.now() >= deadline) throw new Error("Timed out waiting for the four-turn model conversation");
				await Bun.sleep(100);
				remoteReceived = (await callRemote({ op: "received" })) as IrcMessage[];
			}
			const remoteGenerations = (await callRemote({ op: "generations" })) as GenerationRecord[];
			const localGenerations = local.broker.generations;
			if (localGenerations.length !== 2 || remoteGenerations.length !== 2) {
				throw new Error(
					`Expected two generations per machine, got ${localGenerations.length} and ${remoteGenerations.length}`,
				);
			}
			const chainMatches =
				remoteReceived[0]?.body === localGenerations[0].text &&
				local.received[0]?.body === remoteGenerations[0].text &&
				remoteReceived[1]?.body === localGenerations[1].text &&
				local.received[1]?.body === remoteGenerations[1].text;
			if (!chainMatches) throw new Error("Delivered A2A bodies do not match the model-generated turns");
			if ([...localGenerations, ...remoteGenerations].some(generation => generation.outputTokens <= 0)) {
				throw new Error("A model turn had no reported output tokens");
			}
			const localLabel = `local/${localModelId}`;
			const remoteLabel = `${remoteOptions.name}/${remoteModelId}`;
			const turns = [
				{ from: localLabel, to: remoteLabel, generation: localGenerations[0] },
				{ from: remoteLabel, to: localLabel, generation: remoteGenerations[0] },
				{ from: localLabel, to: remoteLabel, generation: localGenerations[1] },
				{ from: remoteLabel, to: localLabel, generation: remoteGenerations[1] },
			].map((turn, index) => ({
				turn: index + 1,
				from: turn.from,
				to: turn.to,
				body: turn.generation.text,
				deliveryOutcome: turn.generation.deliveryOutcome,
				inputTokens: turn.generation.inputTokens,
				outputTokens: turn.generation.outputTokens,
				cost: turn.generation.cost,
			}));
			console.log(
				JSON.stringify(
					{
						ok: true,
						architecture: "native OpenCode Go credential on each machine",
						tag,
						localEndpoint: local.service.pairingEndpoint,
						remoteEndpoint: remotePairingEndpoint,
						turns,
						totalReportedCost: [...localGenerations, ...remoteGenerations].reduce(
							(sum, generation) => sum + generation.cost,
							0,
						),
					},
					null,
					2,
				),
			);
		} else {
			const request = await local.service.sendMessage(
				remoteMachineUuid,
				"LiveRemote",
				"main",
				"cross-machine request",
			);
			const remoteReceived = (await callRemote({ op: "received" })) as IrcMessage[];
			if (remoteReceived.length !== 1 || remoteReceived[0].body !== "cross-machine request") {
				throw new Error("Remote IrcBus did not receive the request exactly once");
			}
			const reply = (await callRemote({
				op: "send",
				machineUuid: local.identity.machineUuid,
				to: "LiveRemote",
				from: "main",
				body: "cross-machine reply",
			})) as { outcome: string };
			if (local.received.length !== 1 || local.received[0].body !== "cross-machine reply") {
				throw new Error("Local IrcBus did not receive the reply exactly once");
			}
			console.log(
				JSON.stringify(
					{
						ok: true,
						localEndpoint: local.service.pairingEndpoint,
						remoteEndpoint: remotePairingEndpoint,
						requestOutcome: request.outcome,
						replyOutcome: reply.outcome,
					},
					null,
					2,
				),
			);
		}
		await callRemote({ op: "stop" });
		remote.stdin.end();
		const exited = await Promise.race([remote.exited.then(() => true), Bun.sleep(3000).then(() => false)]);
		if (!exited) remote.kill();
		remote = undefined;
	} finally {
		await local.service.stop();
		local.broker?.close();
		await fs.rm(local.directory, { recursive: true, force: true });
		if (remote) {
			remote.kill();
			await remote.exited.catch(() => undefined);
		}
	}
}

function argument(args: string[], name: string, fallback: string): string {
	const index = args.indexOf(name);
	return index >= 0 ? (args[index + 1] ?? fallback) : fallback;
}

async function main(): Promise<void> {
	const args = process.argv.slice(2);
	if (args.includes("--node")) {
		const modelId = argument(args, "--model", "");
		await runNode(
			argument(args, "--host", "127.0.0.1"),
			argument(args, "--name", "node"),
			modelId
				? {
						modelId,
						replies: Number(argument(args, "--replies", "0")),
						tag: argument(args, "--tag", "live"),
					}
				: {},
		);
		return;
	}
	await runController(
		argument(args, "--host", "127.0.0.1"),
		argument(args, "--remote-host", "127.0.0.1"),
		args.includes("--llm"),
		argument(args, "--local-model", ""),
		argument(args, "--remote-model", ""),
		{
			sshTarget: argument(args, "--ssh-target", process.env.OMP_FEDERATION_SSH_TARGET ?? ""),
			directory: argument(args, "--remote-dir", process.env.OMP_FEDERATION_REMOTE_DIR ?? ""),
			bun: argument(args, "--remote-bun", process.env.OMP_FEDERATION_REMOTE_BUN ?? "bun"),
			name: argument(args, "--remote-name", "remote"),
		},
	);
}

await main().catch(error => {
	console.error(errorMessage(error));
	process.exitCode = 1;
});
