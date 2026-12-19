/**
 * Manage cross-machine OMP federation through the shared per-user daemon.
 */
import { Args, Command, Flags, renderCommandHelp } from "@oh-my-pi/pi-utils/cli";
import { federationHelp as commandHelp } from "../cli/command-help";
import { daemonClient } from "../daemon/client";
import { FEDERATION_MODULE_KIND, type FederationStatusSnapshot } from "../daemon/modules/federation";
import type { DiscoveredPeer } from "../irc/federation/discovery";
import type { AgentMessageReceipt, AgentReviveReceipt } from "../irc/federation/protocol";
import { DEFAULT_RELAY_PORT, FederationRelayServer } from "../irc/federation/relay";
import type { AgentReadResult, FederationRoster, PendingApproval } from "../irc/federation/service";

const ACTIONS = [
	"status",
	"start",
	"stop",
	"discover",
	"window",
	"pending",
	"pair",
	"approve",
	"confirm",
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

function formatStatus(status: FederationStatusSnapshot): string {
	if (!status.running || !status.local) {
		return `Federation: stopped\nState dir: ${status.stateDir || "(daemon default)"}\nStart with: omp federation start\n`;
	}
	const lines = [
		`Federation: running`,
		`Machine: ${status.local.displayName} (@${status.local.alias}, ${status.local.machineUuid})`,
		`Pairing: ${status.local.pairingEndpoint}`,
		`Federation mTLS: ${status.local.federationEndpoint}`,
		...(status.config.relayEndpoint
			? [
					`WAN Relay: ${status.config.relayEndpoint} (${status.relayConnected ? "connected" : "disconnected"}${
						status.config.disableHolePunch ? ", relay-only" : ", holepunch+relay"
					})`,
				]
			: []),
		`Peers: ${status.peers.length} paired (${status.peers.filter(p => p.online).length} online), ${status.pendingCount} pending`,
	];
	for (const peer of status.peers) {
		const acl = [
			peer.acl.presence ? "presence" : null,
			peer.acl.message ? "message" : null,
			peer.acl.revive ? "revive" : null,
		]
			.filter(Boolean)
			.join(",");
		const transport = peer.lastTransport ? ` · via=${peer.lastTransport}` : "";
		lines.push(
			`  - @${peer.alias} (${peer.displayName}) · ${peer.online ? "online" : "offline"} · ${peer.endpoint}${transport} · acl=[${acl || "none"}] · ${peer.agents.length} agent(s)`,
		);
	}
	return `${lines.join("\n")}\n`;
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

function formatPending(pending: PendingApproval[]): string {
	if (pending.length === 0) return "No pending pairings.\n";
	return `${pending
		.map(
			item =>
				`- ${item.pairingId} (${item.role}, ${item.approved ? "approved" : "awaiting approval"}) · peer=${item.peer.displayName} (${item.peer.listenEndpoint})\n  fingerprint: ${item.fingerprint}`,
		)
		.join("\n")}\n`;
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
				"Endpoint/discovered host (pair), pairingId (approve/confirm), or peer alias/UUID (acl/remove/send)",
			required: false,
		}),
		extra: Args.string({
			description: "Fingerprint (approve) or message body (send)",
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
		duration: Flags.integer({ description: "Pairing window duration in seconds (window)" }),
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
		"# Start federation daemon listener (auto-detects Tailscale/LAN IP + mDNS)\n  omp federation start",
		"# Discover peers on LAN (mDNS) and Tailnet\n  omp federation discover",
		"# Open a pairing window on the responder\n  omp federation window",
		"# Request pairing with a discovered peer or host:port\n  omp federation pair 100.64.0.10:44270",
		"# Approve matching fingerprint on both machines, then confirm on initiator\n  omp federation approve <pairingId> <fingerprint>\n  omp federation confirm <pairingId>",
		"# Grant message ACL to a paired peer and inspect remote agents\n  omp federation acl studio --message\n  omp federation roster",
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
		const client = await daemonClient();
		const call = <T>(method: string, params?: Record<string, unknown>) =>
			client.call<T>(FEDERATION_MODULE_KIND, method, params);

		switch (action) {
			case "status": {
				const status = await call<FederationStatusSnapshot>("status");
				if (flags.json) writeJson(status);
				else process.stdout.write(formatStatus(status));
				return;
			}
			case "start": {
				const bindEndpoint = flags.bind ?? (flags.port !== undefined ? `0.0.0.0:${flags.port}` : undefined);
				const status = await call<FederationStatusSnapshot>("start", {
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
				});
				if (flags.json) writeJson(status);
				else process.stdout.write(formatStatus(status));
				return;
			}
			case "stop": {
				const status = await call<FederationStatusSnapshot>("stop");
				if (flags.json) writeJson(status);
				else process.stdout.write(formatStatus(status));
				return;
			}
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
			case "window": {
				const params = flags.duration !== undefined ? { durationMs: flags.duration * 1000 } : undefined;
				const result = await call<{ expiresAt: number }>("window", params);
				if (flags.json) writeJson(result);
				else process.stdout.write(`Pairing window open until ${new Date(result.expiresAt).toISOString()}\n`);
				return;
			}
			case "pending": {
				const result = await call<{ pending: PendingApproval[] }>("pending");
				if (flags.json) writeJson(result);
				else process.stdout.write(formatPending(result.pending));
				return;
			}
			case "pair": {
				if (!args.target) throw new Error("Usage: omp federation pair <host:port|discovered-name>");
				const pending = await call<PendingApproval>("pair", { target: args.target });
				if (flags.json) writeJson(pending);
				else {
					process.stdout.write(
						`Pairing requested: ${pending.pairingId}\nPeer: ${pending.peer.displayName} (${pending.peer.listenEndpoint})\nFingerprint: ${pending.fingerprint}\nVerify this fingerprint on both machines, then run:\n  omp federation approve ${pending.pairingId} ${pending.fingerprint}\n`,
					);
				}
				return;
			}
			case "approve": {
				if (!args.target || !args.extra) {
					throw new Error("Usage: omp federation approve <pairingId> <fingerprint>");
				}
				const approved = await call<PendingApproval>("approve", {
					pairingId: args.target,
					fingerprint: args.extra,
				});
				if (flags.json) writeJson(approved);
				else {
					process.stdout.write(
						`Approved pairing ${approved.pairingId} (${approved.role}) for ${approved.peer.displayName}.\n${
							approved.role === "initiator"
								? `Finish pairing once the responder approves: omp federation confirm ${approved.pairingId}\n`
								: "Wait for the initiator to run `omp federation confirm`.\n"
						}`,
					);
				}
				return;
			}
			case "confirm": {
				if (!args.target) throw new Error("Usage: omp federation confirm <pairingId>");
				const active = await call<{
					machineUuid: string;
					displayName: string;
					endpoint: string;
					acl: Record<string, boolean>;
				}>("confirm", { pairingId: args.target });
				if (flags.json) writeJson(active);
				else {
					process.stdout.write(
						`Paired with ${active.displayName} (${active.machineUuid}) at ${active.endpoint}.\nDefault ACL: presence=on, message=off. Enable messaging with:\n  omp federation acl ${active.machineUuid} --message\n`,
					);
				}
				return;
			}
			case "acl": {
				if (!args.target) {
					throw new Error("Usage: omp federation acl <peer> [--message|--no-message] [--presence|--no-presence]");
				}
				const patch: Record<string, unknown> = { peer: args.target };
				if (flags.message && flags["no-message"]) throw new Error("Cannot pass both --message and --no-message");
				if (flags.presence && flags["no-presence"])
					throw new Error("Cannot pass both --presence and --no-presence");
				if (flags.revive && flags["no-revive"]) throw new Error("Cannot pass both --revive and --no-revive");
				if (flags.message) patch.message = true;
				else if (flags["no-message"]) patch.message = false;
				if (flags.presence) patch.presence = true;
				else if (flags["no-presence"]) patch.presence = false;
				if (flags.revive) patch.revive = true;
				else if (flags["no-revive"]) patch.revive = false;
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
				if (!args.target) throw new Error("Usage: omp federation remove <peer>");
				const result = await call<{ removed: string }>("remove", { peer: args.target });
				if (flags.json) writeJson(result);
				else process.stdout.write(`Removed peer ${result.removed}\n`);
				return;
			}
			case "roster": {
				const roster = await call<FederationRoster>("roster");
				if (flags.json) writeJson(roster);
				else process.stdout.write(formatRoster(roster));
				return;
			}
			case "announce": {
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
				if (!args.target || !args.extra) {
					throw new Error("Usage: omp federation send <peer> <body> [--to <pid|agent>]");
				}
				const receipt = await call<AgentMessageReceipt>("send", {
					peer: args.target,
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
				if (!args.target) {
					throw new Error("Usage: omp federation read <peer> [target] [--path <json/path>]");
				}
				const target = args.extra ?? flags.to ?? "main";
				const segments = flags.path
					? flags.path
							.split("/")
							.map(part => part.trim())
							.filter(Boolean)
					: undefined;
				const result = await call<AgentReadResult>("read", {
					peer: args.target,
					target,
					...(segments?.length ? { segments } : {}),
				});
				if (flags.json) writeJson(result);
				else process.stdout.write(result.content.endsWith("\n") ? result.content : `${result.content}\n`);
				return;
			}
			case "revive": {
				if (!args.target) {
					throw new Error("Usage: omp federation revive <peer> [target] [--reason <text>]");
				}
				const target = args.extra ?? flags.to ?? "main";
				const receipt = await call<AgentReviveReceipt>("revive", {
					peer: args.target,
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
