# Federation pairing: plan for a two-command setup

Status: proposed, not built. Written 2026-12-19 against `de9f14ca5c` on `feat/federation-a2a-vertical-slice`.

## Goal

Run the same command on both machines, check that one six-digit code matches, answer two yes/no questions. The same flow works from a terminal (`omp federation pair`) and from inside a session (`/federation pair`). Sessions on one machine keep finding each other with no setup, as they do today.

```
MACBOOK PRO                              MAC STUDIO
$ omp federation pair                    $ omp federation pair
Waiting for another machine.             Found mbp (MacBook Pro).
Found studio (Mac Studio).

Code: 482 913                            Code: 482 913
Same code on studio? [Y/n]               Same code on mbp? [Y/n]
Let studio message your agents? [Y/n]    Let mbp message your agents? [Y/n]
Let studio wake parked agents? [y/N]     Let mbp wake parked agents? [y/N]

Paired with studio. Messaging on.        Paired with mbp. Messaging on.
```

## Why change it

The first real run on 2026-12-19 (MacBook Pro and Mac Studio) took 10 commands:

| Stage | Commands | What went wrong |
|---|---|---|
| `start` on both | 2 | Identity error on one machine, daemon exited on the other. Both fixed in `de9f14ca5c` |
| `window`, `discover`, `pair` | 3 | Nothing |
| `approve` on both, `confirm` | 3 | 22-character pairing ID and 43-character fingerprint pasted on both machines. `confirm` before `approve` printed `[Fatal Error]` |
| `acl` on both | 2 | Nothing works until both sides run it, and nothing says so |

After pairing, the first message failed with "No live omp instances" because no session was open on the other machine. The session agent searched the binary's strings to learn the CLI `read` syntax, although its prompt already lists the `agent://<pid>@<machine>` addresses.

## Rules for the new flow

1. One verb. `pair` starts federation if it is off, opens the pairing window, finds the other machine, and resumes a half-finished attempt.
2. Every output ends with the next step.
3. Nothing is saved until both people say yes. A "no", a mismatch or a timeout leaves both machines as they were.
4. No dialog opens unless the person at that machine typed a command. A machine that has not run `pair` refuses pair requests, and the requester is told to run `pair` there.
5. Only a person can accept. The model never sees the code or the questions, and a message from a paired machine cannot start a pairing.

Rule 4 replaces an earlier idea (a dialog that pops up on the second machine by itself). `showEditorAreaDialog` moves keyboard focus into the dialog and "a newer call closes the older one" (`modes/types.ts:516`), so an unsolicited dialog could swallow a keystroke meant for the composer or replace an open tool-approval prompt.

## Existing omp patterns to reuse

No new TUI components. The flow is existing parts with new copy.

| Need | Pattern to follow | Where |
|---|---|---|
| The `/federation` command | A `SlashCommandSpec` entry beside `/collab` and `/join` | `slash-commands/builtin-collaboration.ts` |
| Subcommand list in the dropdown | `subcommands({...})`, with `subcommandOptional: true` so bare `/federation` submits | `slash-commands/helpers/spec-handlers.ts` |
| Live state beside the command name | `getTuiAutocompleteDescription`, as `/collab` shows "Collab: off" | `builtin-collaboration.ts:336` |
| TUI handler | `clearThen(async (ctx, command) => ...)` with `parseSubcommand` | same file |
| Yes/no question | `ctx.showHookConfirm(title, message, options, { kind: "user" })` | `modes/types.ts:1132` |
| Pick one machine out of several | `ctx.showHookSelector(...)` | `modes/types.ts:1283` |
| Result, rejection, failure lines | `ctx.showStatus`, `ctx.showWarning`, `ctx.showError` | `builtin-collaboration.ts` |
| Text-only hosts | A `handle` that calls `runtime.output` and `usage(...)`. `/collab` and `/join` are TUI-only, so `/federation pair` is too; `/federation status` gets a `handle` | `slash-commands/types.ts` |
| Talking to the daemon | `daemonClient().call(FEDERATION_MODULE_KIND, method, params)`, the call the CLI already makes | `commands/federation.ts` |
| Terminal y/n prompts | `createInterface` from `node:readline/promises` | `cli/shell-cli.ts` |
| User mistakes in the terminal | Throw `CliUsageError`, which prints without a stack trace, as `omp collab` does | `cli/usage-error.ts`, `commands/collab.ts:40` |
| Product name in output | Literal `omp` in terminal command strings (46 of 64 command files); `APP_NAME` in slash handlers | `commands/collab.ts:30`, `builtin-collaboration.ts` |
| Agent-facing docs | The `agent://` prompt doc | `prompts/internal-urls/agent.md` |

## Work items

### Protocol and store

- [ ] Add commit-then-reveal to the pairing start. Today `pair_start` sends `initiatorNonce` in the clear (`protocol.ts:64`), so whoever answers second can try nonces until a short code matches. The initiator must send a hash of its nonce first and reveal the nonce only after it has the responder's.
- [ ] Derive the six-digit code from the transcript hash with its own signing domain.
- [ ] Replace `approve` and `confirm` with one state machine: requested, code shown, local yes, both yes, active. Remove the `window`, `pending`, `approve` and `confirm` verbs and their tests. No aliases.
- [ ] Set each side's access (message, revive) from its own answers at activation, so no `acl` command is needed afterwards. `acl` stays for later changes.
- [ ] Keep machines that are already paired working. Add a test that loads a store written by today's build.
- [ ] State the invariant and check it: no peer becomes active unless both operators confirmed the same code. The Mistral session left a TLA model of the old handshake; `~/.claude/CLAUDE.md` asks for a Lean proof for auth state machines.

### Daemon module (`daemon/modules/federation.ts`)

- [ ] `pair`: start the service if stopped, open the window, discover, then either begin a request or join the one already waiting from that machine.
- [ ] `pair_status`, `pair_answer`, `pair_cancel` so both front ends drive the same steps.
- [ ] `status` reports distinct states: off; on, not paired; paired, messaging off; paired, no live sessions; paired, online.
- [ ] Confirm federation returns after a real reboot. A daemon restart restores it with the same identity (checked 2026-12-19 in an isolated daemon directory: kill the daemon, run `status`, it reports running). A reboot adds a locked Keychain and a network that is not up yet, and nothing spawns the daemon until an `omp` command or session runs.
- [ ] When the Keychain is locked (SSH), say so in one line and name the `--identity-file` flag. No silent fallback to a key on disk.

### Terminal front end (`commands/federation.ts`)

- [ ] `omp federation pair` with readline prompts. Refuse on a non-TTY with one line: pairing needs a person at a terminal.
- [ ] User mistakes throw `CliUsageError` with one line plus the next command. No `[Fatal Error]`, no log path.

### Slash front end (`slash-commands/builtin-collaboration.ts`)

- [ ] Design the code dialog and the two access dialogs in Paper, light and dark, before the TUI code. `~/.claude/guides/design-engineering.md` requires it for any rendered change.
- [ ] `/federation` with `start`, `pair`, `status`, `stop`, `remove`. Bare `/federation` prints the state and the next command.
- [ ] `pair` and `remove` with several candidates open a selector. One candidate is preselected.
- [ ] Code check and the two access questions as `showHookConfirm` dialogs. Default answers: message yes, wake parked agents no.
- [ ] Copy pass with `emil-unslop-writing` and `emil-design-foundations`.

### Agent-facing docs

- [ ] Add the remote subagent form `agent://<pid>@<machine>/<id>` to `prompts/internal-urls/agent.md`. The file already lists `agent://peers?remote`, `agent://<pid>@<machine>` and `agent://@<machine>`.

### Verification

- [ ] Protocol tests: a responder that picks its nonce after seeing the initiator's cannot steer the code; a reveal that does not match its commitment aborts; a "no" on either side leaves both stores unchanged; a timeout leaves both stores unchanged.
- [ ] Slash tests under `test/slash-commands/`: each verb reaches the same daemon method as its CLI twin.
- [ ] Drive `/federation pair` in a PTY, keyboard only, at 80 and 60 columns: off, waiting, code shown, "no", timeout, paired.
- [ ] Live run on MacBook Pro and Mac Studio: pair from a terminal on one and a session on the other, then a message round trip, a remote read and a remote revive.
- [ ] Two sessions on one machine still message each other with no pairing. Passed on `de9f14ca5c` (2026-12-19): one session wrote to another's `agent://<pid>` and the message arrived. Run it again after the handshake change. `agent://peers` lists only sessions in the same project; `agent://peers?all` lists every project.
- [ ] Review gates before the PR: `emil-ui-review`, `emil-unslop-code`, `differential-review:diff-review`, and the security review in `~/.claude/guides/security.md` for the handshake.
- [ ] Update this folder's `README.md` and add a federation section to `docs/cli-reference.md`, which has none today. Then delete this file.

## Out of scope

- WAN relay and hole-punch behaviour.
- A status-line segment for federation. Add one later, shaped like the `collab` segment in `ui/status/segments.ts:886`, if the state proves hard to see.
- Unsolicited pair requests and desktop notifications. Rule 4 removes the need.

## Open decision

Two identical commands instead of the three sketched earlier (`start` twice, then `pair`). `start` stays for turning federation back on after `stop`.
