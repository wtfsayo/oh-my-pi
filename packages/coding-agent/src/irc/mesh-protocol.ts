/**
 * Wire protocol of the agent mesh: omp instances on one machine messaging
 * each other's agents through the daemon's `agents` room unit.
 *
 * Each instance attaches one tunnel (LF-delimited JSON) to the daemon's single
 * global room and advertises its project directory; listings default to the
 * instance's own project, while addressing by pid works across projects.
 * An instance is addressed by its pid: `agent://<pid>` is its main agent,
 * `agent://<pid>/<id>` one of its subagents. The room only forwards; delivery
 * semantics (inject, wake, revive) stay with the recipient's local IrcBus.
 *
 * Implementations: `daemon/modules/agents.ts` (room), `irc/mesh.ts` (instance).
 */
import type { AgentStatus } from "../registry/agent-hub-types";
import type { IrcDeliveryReceipt } from "./irc-types";

/** Daemon module kind and `caps` key. */
export const AGENT_MESH_KIND = "agents";
/** Bumped on incompatible changes to the messages below. */
export const AGENT_MESH_VERSION = 5;
/** Key of the one room unit, in the global scope. */
export const AGENT_MESH_ROOM_KEY = "room";

/** Status and transcript location published by a subagent's owning process. */
export interface MeshSubagent {
	id: string;
	status: AgentStatus;
	sessionFile: string;
}

/** Current registry state advertised by an instance. */
export interface MeshState {
	/** Canonical project directory (`canonicalProjectDir`) the instance runs in. */
	project: string;
	/** Root transcript; its artifact directory holds the published outputs. */
	sessionFile: string | null;
	/** Id of the root session (`--resume <id>`). Optional: older builds omit it. */
	sessionId?: string;
	/** Runtime cwd of the root session; differs from {@link project} after `/move`. Optional: older builds omit it. */
	cwd?: string;
	status: AgentStatus | "unknown";
	/**
	 * Epoch ms of the main agent's last activity the registry recorded, as of this
	 * publish. Republished on status transitions, not per event. Optional: older builds omit it.
	 */
	lastActivity?: number;
	agents: MeshSubagent[];
	/** Title of the root session; peers show it in place of the pid. */
	title?: string;
}

/** One instance in the room, as the roster shows it. */
export interface MeshPeer extends MeshState {
	pid: number;
}

/** One session advertised by a paired remote machine over federation presence. */
export interface MeshRemoteSession {
	instanceId: string;
	agentId: string;
	displayName: string;
	status: string;
	pid?: number;
	project?: string;
	cwd?: string;
	title?: string;
}

/** One paired remote machine as bridged into the local agent mesh. */
export interface MeshRemoteMachine {
	machineUuid: string;
	alias: string;
	displayName: string;
	endpoint: string;
	online: boolean;
	acl: {
		presence: boolean;
		message: boolean;
		revive: boolean;
	};
	sessions: MeshRemoteSession[];
}

export type MeshRemoteReadResult =
	| { ok: true; content: string; contentType: string; notes?: string[] }
	| { ok: false; error: string };

export interface MeshRemoteReviveResult {
	outcome: "revived" | "already_live" | "failed";
	status?: string;
	error?: string;
}

/** Instance → room. */
export type MeshUp =
	| { t: "state"; state: MeshState }
	| { t: "send"; id: string; toPid: number; to: string; from: string; body: string; progress?: boolean }
	| {
			t: "send_remote";
			id: string;
			machine: string;
			toPid?: number;
			to: string;
			from: string;
			body: string;
			progress?: boolean;
	  }
	| {
			t: "read_remote";
			id: string;
			machine: string;
			toPid?: number;
			target: string;
			segments?: string[];
	  }
	| { t: "read_result"; id: string; result: MeshRemoteReadResult }
	| {
			t: "revive_remote";
			id: string;
			machine: string;
			toPid?: number;
			target: string;
			from: string;
			reason?: string;
	  }
	| { t: "revive_result"; id: string; result: MeshRemoteReviveResult }
	| { t: "user_input" }
	| { t: "receipt"; id: string; receipt: IrcDeliveryReceipt };

/** Room → instance. */
export type MeshDown =
	| { t: "roster"; peers: MeshPeer[] }
	| { t: "peer"; peer: MeshPeer }
	| { t: "remote_roster"; machines: MeshRemoteMachine[] }
	| {
			t: "deliver";
			id: string;
			fromPid?: number;
			fromMachine?: string;
			from: string;
			to: string;
			body: string;
			progress?: boolean;
			allowRevive?: boolean;
	  }
	| { t: "receipt"; id: string; receipt: IrcDeliveryReceipt }
	| { t: "read_local"; id: string; target: string; segments?: string[] }
	| { t: "read_result"; id: string; result: MeshRemoteReadResult }
	| { t: "revive_local"; id: string; target: string; from: string; reason?: string }
	| { t: "revive_result"; id: string; result: MeshRemoteReviveResult };

/** Split LF-delimited JSON from a tunnel's byte stream. */
export function lineReader(onMessage: (message: unknown) => void): (chunk: Uint8Array) => void {
	const decoder = new TextDecoder();
	let buffered = "";
	return chunk => {
		buffered += decoder.decode(chunk, { stream: true });
		for (let newline = buffered.indexOf("\n"); newline >= 0; newline = buffered.indexOf("\n")) {
			const line = buffered.slice(0, newline).trim();
			buffered = buffered.slice(newline + 1);
			if (!line) continue;
			try {
				onMessage(JSON.parse(line));
			} catch {
				// Malformed line from a mismatched build: skip it.
			}
		}
	};
}

/**
 * A mesh address:
 * - local machine: `<pid>` or `<pid>/<id>`
 * - paired remote machine: `<pid>@<machine>`, `<pid>@<machine>/<id>`, or `@<machine>[/<id>]`
 */
export interface PeerAddress {
	/** Remote paired machine alias or UUID; omitted for instances on this machine. */
	machine?: string;
	/** Instance PID; omitted only for `@<machine>` shorthand. */
	pid?: number;
	/** Agent id inside that instance; undefined means its main agent. */
	id?: string;
}

/** Parse `<pid>[/<id>]` or `[<pid>]@<machine>[/<id>]`; undefined for a local id. */
export function parsePeerAddress(address: string): PeerAddress | undefined {
	const local = /^(\d+)(?:\/([A-Za-z0-9_.-]+))?$/.exec(address);
	if (local) {
		return { pid: Number(local[1]), ...(local[2] ? { id: local[2] } : {}) };
	}
	const remote = /^(\d+)?@([A-Za-z0-9_.-]+)(?:\/([A-Za-z0-9_.-]+))?$/.exec(address);
	if (!remote) return undefined;
	return {
		machine: remote[2],
		...(remote[1] ? { pid: Number(remote[1]) } : {}),
		...(remote[3] ? { id: remote[3] } : {}),
	};
}

/** Text form of a {@link PeerAddress}, as used for `IrcMessage.from`/`to`. */
export function formatPeerAddress(address: PeerAddress): string {
	if (address.machine !== undefined) {
		const base = address.pid !== undefined ? `${address.pid}@${address.machine}` : `@${address.machine}`;
		return address.id ? `${base}/${address.id}` : base;
	}
	return address.id ? `${address.pid}/${address.id}` : String(address.pid);
}
