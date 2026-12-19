/**
 * Manage cross-machine OMP federation through the shared per-user daemon.
 */
import { createInterface, type Interface } from "node:readline/promises";
import { errorMessage } from "@oh-my-pi/pi-utils";
import { Args, CliUsageError, Command, Flags, renderCommandHelp } from "@oh-my-pi/pi-utils/cli";
import { federationHelp as commandHelp } from "../cli/command-help";
import { daemonClient } from "../daemon/client";
import {
	FEDERATION_MODULE_KIND,
	type FederationMachineSummary,
	type FederationStatusSnapshot,
} from "../daemon/modules/federation";
import type { DiscoveredPeer } from "../irc/federation/discovery";
import type { AgentMessageReceipt, AgentReviveReceipt } from "../irc/federation/protocol";
import { DEFAULT_RELAY_PORT, FederationRelayServer } from "../irc/federation/relay";
import type { AgentReadResult, FederationRoster } from "../irc/federation/service";
import {
	accessQuestion,
	CHOOSE_MACHINE,
	codeQuestion,
	describeCandidate,
	type FederationCall,
	findPairedMachine,
	formatFederationState,
	MACHINE_NUMBER,
	messagesOffLine,
	PAIR_NEEDS_TERMINAL,
	type PairFlowUi,
	peerRefusalLine,
	runPairFlow,
	unknownMachineLine,
	unpairedLine,
	wakingOffLine,
} from "./federation-pair-flow";

const PAIR_COMMAND = "omp federation pair";
const STATUS_COMMAND = "omp federation status";

const ACTIONS = [
	"status",
	"start",
	"stop",
	"discover",
	"pair",
	"acl",
	"remove",
	"roster",
	"announce",
	"send",
	"read",
	"revive",
	"relay",
] as const;

type FederationAction = (typeof ACTIONS)[number];

function writeJson(value: unknown): void {
	process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

/** Questions over readline: the same text as the session's dialogs, answered with `[y/N]`. */
function readlinePairUi(rl: Interface): PairFlowUi {
	let shown = "";
	const say = (lines: string[]): void => {
		shown = "";
		process.stdout.write(`${lines.join("\n")}\n`);
	};
	const ask = async (prompt: string, signal: AbortSignal): Promise<string | undefined> => {
		try {
			return await rl.question(`${prompt} `, { signal });
		} catch (error) {
			if (!signal.aborted) throw error;
			process.stdout.write("\n");
			return undefined;
		}
	};
	const yesNo = async (prompt: string, preselected: boolean, signal: AbortSignal): Promise<boolean | undefined> => {
		while (true) {
			const answer = await ask(`${prompt} ${preselected ? "[Y/n]" : "[y/N]"}`, signal);
			if (answer === undefined) return undefined;
			const word = answer.trim().toLowerCase();
			if (!word) return preselected;
			if (word === "y" || word === "yes") return true;
			if (word === "n" || word === "no") return false;
		}
	};
	return {
		async progress(text, hint, signal) {
			const block = hint ? `${text}\n${hint}` : text;
			if (block !== shown) {
				process.stdout.write(`${block}\n`);
				shown = block;
			}
			if (signal.aborted) return undefined;
			const { promise, resolve } = Promise.withResolvers<undefined>();
			signal.addEventListener("abort", () => resolve(undefined), { once: true });
			return promise;
		},
		async chooseMachine(candidates, signal) {
			say([
				CHOOSE_MACHINE,
				...candidates.map(
					(candidate, index) => `  ${index + 1}. ${candidate.displayName}  ${describeCandidate(candidate)}`,
				),
			]);
			while (true) {
				const answer = await ask(MACHINE_NUMBER, signal);
				if (answer === undefined) return undefined;
				const picked = candidates[Number.parseInt(answer.trim(), 10) - 1];
				if (picked) return picked;
			}
		},
		async confirmCode(peer, code, signal) {
			const question = codeQuestion(peer, code);
			say(question.lines);
			return yesNo(question.prompt, false, signal);
		},
		async askAccess(kind, peer, preselected, signal) {
			const question = accessQuestion(kind, peer);
			say(question.lines);
			return yesNo(question.prompt, preselected, signal);
		},
	};
}

/** `omp federation pair`: run the session at this terminal; Ctrl+C cancels it and exits 130. */
async function pairAtTerminal(call: FederationCall, target: string | undefined): Promise<void> {
	const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
	const interrupted = new AbortController();
	const interrupt = (): void => interrupted.abort();
	// Raw-mode readline reports Ctrl+C itself; the process signal covers the moments it is not reading.
	rl.on("SIGINT", interrupt);
	process.on("SIGINT", interrupt);
	try {
		const result = await runPairFlow(call, readlinePairUi(rl), {
			target,
			pairCommand: PAIR_COMMAND,
			signal: interrupted.signal,
		});
		process.stdout.write(`${result.lines.join("\n")}\n`);
		if (interrupted.signal.aborted) process.exitCode = 130;
		else if (result.status.phase !== "paired") process.exitCode = 1;
	} finally {
		process.off("SIGINT", interrupt);
		rl.close();
	}
}

function formatDiscovered(peers: DiscoveredPeer[]): string {
	if (peers.length === 0) return "No OMP federation peers discovered on LAN or Tailnet.\n";
	const lines = peers.map(peer => {
		const tags = [peer.source, peer.paired ? "paired" : "unpaired"];
		if (peer.endpointChanged) tags.push("endpoint-changed");
		if (peer.tailscaleDnsName) tags.push(peer.tailscaleDnsName);
		return `- ${peer.displayName} · ${peer.pairingEndpoint} [${tags.join(", ")}]${peer.machineUuid ? ` (${peer.machineUuid})` : ""}`;
	});
	return `${lines.join("\n")}\n`;
}

/** The boolean an `--x` / `--no-x` flag pair sets, if either. */
function flagPair(on: boolean | undefined, off: boolean | undefined, name: string): boolean | undefined {
	if (on && off) throw new CliUsageError(`Pass --${name} or --no-${name}, not both.`);
	if (on) return true;
	if (off) return false;
	return undefined;
}

function formatRoster(roster: FederationRoster): string {
	const lines = [`Local: ${roster.local.displayName} (@${roster.local.alias}) · ${roster.local.pairingEndpoint}`];
	if (roster.peers.length === 0) {
		lines.push("No paired peers.");
		return `${lines.join("\n")}\n`;
	}
	for (const peer of roster.peers) {
		const transport = peer.lastTransport ? ` · via=${peer.lastTransport}` : "";
		lines.push(
			`\n@${peer.alias} (${peer.displayName}) · ${peer.online ? "online" : "offline"} · ${peer.endpoint}${transport} · message=${peer.acl.message ? "on" : "off"} · revive=${peer.acl.revive ? "on" : "off"}`,
		);
		if (peer.agents.length === 0) {
			lines.push("  (no advertised agents)");
		} else {
			for (const agent of peer.agents) {
				const addr =
					agent.pid !== undefined
						? agent.agentId === "main"
							? `agent://${agent.pid}@${peer.alias}`
							: `agent://${agent.pid}@${peer.alias}/${agent.agentId}`
						: `agent://@${peer.alias}/${agent.agentId}`;
				lines.push(`  - ${addr} (${agent.status})${agent.title ? `: ${agent.title}` : ""}`);
			}
		}
	}
	return `${lines.join("\n")}\n`;
}

export default class Federation extends Command {
	static description = commandHelp.description;

	static args = {
		action: Args.string({
			description: "Federation action",
			required: false,
			options: [...ACTIONS],
		}),
		target: Args.string({
			description:
				"Machine to pair with, by name or host:port (pair), or a paired machine (acl/remove/send/read/revive)",
			required: false,
		}),
		extra: Args.string({
			description: "Message body (send) or remote target (read/revive)",
			required: false,
		}),
	};

	static flags = {
		json: Flags.boolean({ description: "Output JSON" }),
		name: Flags.string({ description: "Display name for this machine (start)" }),
		bind: Flags.string({ description: "Bind address host:port (start)" }),
		"advertise-host": Flags.string({ description: "Reachable host/IP advertised to peers (start)" }),
		port: Flags.integer({ description: "Pairing port (start or discover probe)" }),
		"state-dir": Flags.string({ description: "Override federation state directory (start)" }),
		"identity-file": Flags.string({
			description: "Store machine identity in a private file instead of the OS vault (start)",
		}),
		"no-mdns": Flags.boolean({ description: "Disable LAN mDNS discovery/advertisement (start)" }),
		"no-tailscale": Flags.boolean({ description: "Disable Tailnet discovery (start)" }),
		relay: Flags.string({ description: "WAN rendezvous/relay server host:port (start)" }),
		stun: Flags.string({ description: "Comma-separated STUN server host:port list (start)" }),
		"no-hole-punch": Flags.boolean({ description: "Disable UDP hole-punching and use relay-only fallback (start)" }),
		"no-stun": Flags.boolean({ description: "Disable built-in UDP STUN reflector (relay)" }),
		timeout: Flags.integer({ description: "Discovery timeout in ms (discover)" }),
		all: Flags.boolean({ description: "Include online Tailnet hosts without an open federation port (discover)" }),
		message: Flags.boolean({ description: "Enable message ACL (acl)" }),
		"no-message": Flags.boolean({ description: "Disable message ACL (acl)" }),
		presence: Flags.boolean({ description: "Enable presence ACL (acl)" }),
		"no-presence": Flags.boolean({ description: "Disable presence ACL (acl)" }),
		revive: Flags.boolean({ description: "Enable revive ACL (acl)" }),
		"no-revive": Flags.boolean({ description: "Disable revive ACL (acl)" }),
		to: Flags.string({ description: "Target agent/PID on remote machine (send/read/revive)" }),
		from: Flags.string({ description: "Sender label (send/revive)" }),
		path: Flags.string({ description: "Slash-separated JSON extraction path (read)" }),
		reason: Flags.string({ description: "Optional reason included in signed revive request (revive)" }),
	};

	static examples = [
		"# Pair with another machine: run this on both and check that the codes match\n  omp federation pair",
		"# Pair with one machine by name or address\n  omp federation pair studio\n  omp federation pair 100.64.0.10:44270",
		"# See paired machines\n  omp federation status",
		"# Allow messages with a paired machine, or unpair it\n  omp federation acl studio --message\n  omp federation remove studio",
	];

	async run(): Promise<void> {
		const { args, flags } = await this.parse(Federation);
		if (!args.action) {
			renderCommandHelp("omp", "federation", Federation);
			return;
		}
		const action = args.action as FederationAction;
		if (action === "relay") {
			const bindEndpoint =
				flags.bind ?? (flags.port !== undefined ? `0.0.0.0:${flags.port}` : `0.0.0.0:${DEFAULT_RELAY_PORT}`);
			const server = new FederationRelayServer({
				bindEndpoint,
				enableStunReflector: !flags["no-stun"],
			});
			await server.start();
			if (flags.json) {
				writeJson({ endpoint: server.endpoint, stunEndpoint: server.stunEndpoint ?? null });
			} else {
				process.stdout.write(
					`OMP federation zero-knowledge relay listening on ${server.endpoint}${
						server.stunEndpoint ? ` (STUN UDP reflector on ${server.stunEndpoint})` : ""
					}\nPress Ctrl+C to stop.\n`,
				);
			}
			await new Promise<void>(resolve => {
				const shutdown = (): void => {
					process.off("SIGINT", shutdown);
					process.off("SIGTERM", shutdown);
					void server.stop().finally(resolve);
				};
				process.on("SIGINT", shutdown);
				process.on("SIGTERM", shutdown);
			});
			return;
		}
		if (action === "pair") {
			if (flags.json) throw new CliUsageError(`pair has no JSON output. Run ${PAIR_COMMAND} without --json.`);
			if (!process.stdin.isTTY || !process.stdout.isTTY) throw new CliUsageError(PAIR_NEEDS_TERMINAL);
		}
		const peerUsage: Partial<Record<FederationAction, string>> = {
			acl: "acl needs a machine: omp federation acl <machine> --message.",
			remove: "remove needs a machine: omp federation remove <machine>.",
			send: "send needs a machine and a message: omp federation send <machine> <message>.",
			read: "read needs a machine: omp federation read <machine> [target].",
			revive: "revive needs a machine: omp federation revive <machine> [target].",
		};
		const missing = peerUsage[action];
		if (missing && (!args.target || (action === "send" && !args.extra))) throw new CliUsageError(missing);
		const acl = {
			message: flagPair(flags.message, flags["no-message"], "message"),
			presence: flagPair(flags.presence, flags["no-presence"], "presence"),
			revive: flagPair(flags.revive, flags["no-revive"], "revive"),
		};
		if (action === "acl" && Object.values(acl).every(value => value === undefined)) {
			throw new CliUsageError("acl needs --message, --presence or --revive (or a --no- form).");
		}

		const client = await daemonClient();
		// A refusal from the daemon is for the operator to read: one line, no stack trace.
		const call: FederationCall = async <T>(method: string, params?: Record<string, unknown>): Promise<T> => {
			try {
				return await client.call<T>(FEDERATION_MODULE_KIND, method, params);
			} catch (error) {
				throw new CliUsageError(errorMessage(error));
			}
		};
		let self = "this-machine";
		/** A request another machine answers; its refusal names the command that lifts it. */
		const askPeer = async <T>(
			peer: FederationMachineSummary,
			method: string,
			params: Record<string, unknown>,
		): Promise<T> => {
			try {
				return await client.call<T>(FEDERATION_MODULE_KIND, method, params);
			} catch (error) {
				throw new CliUsageError(peerRefusalLine(peer.displayName, self, errorMessage(error)));
			}
		};
		const writeState = (status: FederationStatusSnapshot): void => {
			if (flags.json) writeJson(status);
			else process.stdout.write(`${formatFederationState(status, { pairCommand: PAIR_COMMAND }).join("\n")}\n`);
		};
		/** Actions that need federation running, checked here so the daemon's refusal never surfaces as a crash. */
		const running = async (): Promise<FederationStatusSnapshot> => {
			const status = await call<FederationStatusSnapshot>("status");
			if (status.state === "off") {
				throw new CliUsageError(`Federation is off. Run ${PAIR_COMMAND} to connect another machine.`);
			}
			if (status.state === "starting") {
				throw new CliUsageError(formatFederationState(status, { pairCommand: PAIR_COMMAND }).join(" "));
			}
			if (status.local) self = status.local.alias;
			return status;
		};
		/** The paired machine the action names, resolved here so an unknown name is a usage error. */
		const machine = async (): Promise<FederationMachineSummary> => {
			const selector = args.target ?? "";
			const found = findPairedMachine((await running()).machines, selector);
			if (!found) throw new CliUsageError(unknownMachineLine(selector, STATUS_COMMAND));
			return found;
		};

		switch (action) {
			case "status":
				writeState(await call<FederationStatusSnapshot>("status"));
				return;
			case "start": {
				const bindEndpoint = flags.bind ?? (flags.port !== undefined ? `0.0.0.0:${flags.port}` : undefined);
				writeState(
					await call<FederationStatusSnapshot>("start", {
						...(flags.name ? { displayName: flags.name } : {}),
						...(bindEndpoint ? { bindEndpoint } : {}),
						...(flags["advertise-host"] ? { advertiseHost: flags["advertise-host"] } : {}),
						...(flags["state-dir"] ? { stateDir: flags["state-dir"] } : {}),
						...(flags["identity-file"] ? { identityFile: flags["identity-file"] } : {}),
						...(flags["no-mdns"] ? { mdns: false } : {}),
						...(flags["no-tailscale"] ? { tailscale: false } : {}),
						...(flags.relay ? { relayEndpoint: flags.relay } : {}),
						...(flags.stun
							? {
									stunServers: flags.stun
										.split(",")
										.map(item => item.trim())
										.filter(Boolean),
								}
							: {}),
						...(flags["no-hole-punch"] ? { disableHolePunch: true } : {}),
					}),
				);
				return;
			}
			case "stop":
				writeState(await call<FederationStatusSnapshot>("stop"));
				return;
			case "discover": {
				const result = await call<{ peers: DiscoveredPeer[] }>("discover", {
					...(flags.timeout !== undefined ? { timeoutMs: flags.timeout } : {}),
					...(flags.port !== undefined ? { ports: [flags.port] } : {}),
					...(flags.all ? { includeOfflineServices: true } : {}),
				});
				if (flags.json) writeJson(result);
				else process.stdout.write(formatDiscovered(result.peers));
				return;
			}
			case "pair":
				await pairAtTerminal(call, args.target);
				return;
			case "acl": {
				const peer = await machine();
				const patch: Record<string, unknown> = { peer: peer.machineUuid };
				if (acl.message !== undefined) patch.message = acl.message;
				if (acl.presence !== undefined) patch.presence = acl.presence;
				if (acl.revive !== undefined) patch.revive = acl.revive;
				const result = await call<{ peer: FederationRoster["peers"][number] }>("acl", patch);
				if (flags.json) writeJson(result);
				else {
					const p = result.peer;
					process.stdout.write(
						`Updated ACL for @${p.alias} (${p.displayName}): presence=${p.acl.presence} message=${p.acl.message} revive=${p.acl.revive}\n`,
					);
				}
				return;
			}
			case "remove": {
				const peer = await machine();
				const result = await call<{ removed: string }>("remove", { peer: peer.machineUuid });
				if (flags.json) writeJson(result);
				else process.stdout.write(`${unpairedLine(peer.displayName)}\n`);
				return;
			}
			case "roster": {
				await running();
				const roster = await call<FederationRoster>("roster");
				if (flags.json) writeJson(roster);
				else process.stdout.write(formatRoster(roster));
				return;
			}
			case "announce": {
				await running();
				const result = await call<{
					updates: Array<{ machineUuid: string; ok: boolean; error?: string }>;
					pairingEndpoint: string;
				}>("announce");
				if (flags.json) writeJson(result);
				else {
					process.stdout.write(
						`Announced ${result.pairingEndpoint} to ${result.updates.length} peer(s) (${result.updates.filter(u => u.ok).length} succeeded).\n`,
					);
				}
				return;
			}
			case "send": {
				const peer = await machine();
				if (!peer.messaging) throw new CliUsageError(messagesOffLine(peer.displayName, peer.alias));
				const receipt = await askPeer<AgentMessageReceipt>(peer, "send", {
					peer: peer.machineUuid,
					body: args.extra,
					...(flags.to ? { to: flags.to } : {}),
					...(flags.from ? { from: flags.from } : {}),
				});
				if (flags.json) writeJson(receipt);
				else {
					process.stdout.write(
						`Delivered to ${args.target}/${receipt.to}: ${receipt.outcome}${receipt.error ? ` (${receipt.error})` : ""}\n`,
					);
				}
				return;
			}
			case "read": {
				const peer = await machine();
				const target = args.extra ?? flags.to ?? "main";
				const segments = flags.path
					? flags.path
							.split("/")
							.map(part => part.trim())
							.filter(Boolean)
					: undefined;
				if (!peer.messaging) throw new CliUsageError(messagesOffLine(peer.displayName, peer.alias));
				const result = await askPeer<AgentReadResult>(peer, "read", {
					peer: peer.machineUuid,
					target,
					...(segments?.length ? { segments } : {}),
				});
				if (flags.json) writeJson(result);
				else process.stdout.write(result.content.endsWith("\n") ? result.content : `${result.content}\n`);
				return;
			}
			case "revive": {
				const peer = await machine();
				const target = args.extra ?? flags.to ?? "main";
				if (!peer.revive) throw new CliUsageError(wakingOffLine(peer.displayName, peer.alias));
				const receipt = await askPeer<AgentReviveReceipt>(peer, "revive", {
					peer: peer.machineUuid,
					target,
					...(flags.from ? { from: flags.from } : {}),
					...(flags.reason ? { reason: flags.reason } : {}),
				});
				if (flags.json) writeJson(receipt);
				else {
					process.stdout.write(
						`Revive ${args.target}/${receipt.target}: ${receipt.outcome}${
							receipt.status ? ` (status=${receipt.status})` : ""
						}${receipt.error ? ` (${receipt.error})` : ""}\n`,
					);
				}
				return;
			}
		}
	}
}
