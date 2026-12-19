/-
Model of the OMP federation pairing consent rule.

Mirrors (read-only) packages/coding-agent/src/irc/federation/store.ts and service.ts
on branch feat/federation-a2a-vertical-slice. Each Lean function names the
TypeScript function and lines it mirrors in a comment.

Modeling gaps (deliberate, see the report): cryptography (signatures are
authenticity tags: an envelope's `from` field, which the network cannot forge),
hashes (transcriptHash is the transcript itself; fingerprintsEqual is structural
equality), the six-digit code derivation, TLS transport proofs, persistence,
rate limits, key-conflict checks and wall-clock timing.
-/

/-! ## Basic types -/

/-- The local operator's answer grants; mirrors `PairAccess` (store.ts:31-34). -/
structure Grants where
  message : Bool
  revive : Bool
deriving DecidableEq, Repr

/-- The ACL stored for an active peer; mirrors `PeerAcl` (store.ts:26-30). -/
structure Acl where
  presence : Bool
  message : Bool
  revive : Bool
deriving DecidableEq, Repr

/-- Presence is always granted; mirrors activate's acl construction (store.ts:401). -/
def aclOf (g : Grants) : Acl :=
  { presence := true, message := g.message, revive := g.revive }

/-- Role in a pairing; mirrors `PendingPeer.role` (store.ts:12). -/
inductive Role where
  | initiator
  | responder
deriving DecidableEq, Repr

/--
A pairing transcript; mirrors `PairTranscript` (protocol.ts) minus identities'
key material. The pairing identity IS the transcript: the spec defines "the SAME
pairing" as same transcript, hence same code. transcriptHash is modeled as the
transcript itself (hash omitted).
-/
structure Transcript where
  pairingId : String
  initiatorNonce : String
  responderNonce : String
  initiator : String
  responder : String
deriving DecidableEq, Repr

/-- A pending pairing record; mirrors `PendingPeer` (store.ts:6-23).
`localConfirmSent`, `transportVerified`, `commitReceived` and `challenge` are
omitted: they are write-only in the implementation (set in service.ts:1417,1549,
1792,1800, never read for any pairing-state decision). -/
structure Pending where
  transcript : Transcript
  role : Role
  createdAt : Nat
  expiresAt : Nat
  accepted : Option Grants
  remoteConfirmReceived : Bool
deriving DecidableEq, Repr

/-- An active peer; mirrors `ActivePeer` (store.ts:36-50) minus key material,
presence and endpoint bookkeeping, none of which gate pairing state. -/
structure Active where
  peerUuid : String
  transcript : Transcript
  acl : Acl
deriving DecidableEq, Repr

/-- Stable machine-readable pair_error codes; mirrors `PAIR_ERROR` (protocol.ts:41-50)
plus the fallback codes the socket layers use (service.ts:298-330). -/
inductive ErrCode where
  | closed             -- "pairing_closed"
  | approvalRequired   -- "approval_required"
  | pairRejected       -- "pair_rejected"
  | pairingRejected    -- "pairing_rejected" (plaintext socket fallback)
  | federationRejected -- "federation_rejected" (TLS socket fallback)
deriving DecidableEq, Repr

/-- Pairing outcomes; mirrors `PairingOutcome` (service.ts:213-221), keyed by
transcript instead of pairingId (see the report: pairingId reuse after the
replay-cache expiry is outside the model's freshness gates). -/
inductive Outcome where
  | pending
  | active
  | rejectedLocal
  | rejectedRemote
  | expired
  | superseded (winner : String)
  | failed
deriving DecidableEq, Repr

/-- The two machines. -/
inductive Side where
  | I
  | R
deriving DecidableEq, Repr

def Side.peer : Side → Side
  | .I => .R
  | .R => .I

/-- Initiator-side handshake continuation; mirrors the lockstep channel state
inside `requestPair` (service.ts:668-738). -/
inductive OutPhase where
  | awaitResponse
  | awaitAck (responderNonce responderUuid : String)
deriving DecidableEq, Repr

structure Outgoing where
  pairingId : String
  initiatorNonce : String
  startedAt : Nat
  phase : OutPhase
deriving DecidableEq, Repr

/-- Responder-side handshake continuation; mirrors the lockstep channel state
inside `#handleStart` (service.ts:1472-1515). -/
structure Incoming where
  pairingId : String
  initiatorNonce : String
  responderNonce : String
  initiatorUuid : String
deriving DecidableEq, Repr

/-- Confirm-loop phase; mirrors the loop state of `#runConfirmLoop`
(service.ts:1364-1394). -/
inductive LoopPhase where
  | ready
  | awaiting (sentAt : Nat)
  | retryAt (t : Nat)
  | transport
deriving DecidableEq, Repr

/-- One background confirm loop; mirrors `#confirmLoops` (service.ts:446-448).
The transcript snapshot is kept for outcome keying (the TS loop is keyed by
pairingId only; see the report). -/
structure ConfirmLoop where
  pairingId : String
  transcript : Transcript
  phase : LoopPhase
deriving DecidableEq, Repr

/-- One machine's state; mirrors `PersistedState` (store.ts:53-66) plus the
service-side pairing bookkeeping (service.ts:440-460). Fields marked
[AUX] are proof auxiliaries with no counterpart in the implementation; they
record history so the theorems can be stated over states. -/
structure MachineState where
  uuid : String
  pendings : List Pending
  actives : List Active
  -- store.ts seenPairingIds: pairingId -> expiry
  seenPairingIds : List (String × Nat)
  -- service.ts #rejectedHere: responder rejections a confirm is refused against
  rejectedHere : List Transcript
  -- service.ts #pairingWindowUntil
  windowUntil : Nat
  outgoing : List Outgoing
  incoming : List Incoming
  loops : List ConfirmLoop
  -- transport snapshots: the caller's copy of the pending, read before the
  -- transport round trips (service.ts:1677, 1776). This is the copy the OLD
  -- activate trusted (theorem 5).
  transportSnap : Option (Transcript × Pending)
  -- service.ts #outcomes, keyed by transcript (see Outcome)
  outcomes : List (Transcript × Outcome)
  -- [AUX] every successful acceptPair: the operator's answers, in order
  answerLog : List (Transcript × Grants)
  -- [AUX] every successful rejectPair (local no)
  rejectLog : List Transcript
  -- [AUX] every pending settled as expired (sweep or confirm-loop exit)
  expireLog : List Transcript
  -- [AUX] every pending ever created here: pairingId -> transcript
  pairingIndex : List (String × Transcript)
deriving DecidableEq, Repr

/-- A wire message; mirrors the `PairMessage` frames that change pairing state
(protocol.ts). Signature fields are omitted: authenticity is the envelope's
`from`, which the network cannot forge. -/
inductive Msg where
  | start (pairingId initiatorNonce initiator : String)
  | response (pairingId responderNonce responder : String)
  | reveal (pairingId initiatorNonce : String)
  | revealAck (pairingId : String) (t : Transcript)
  | confirm (pairingId : String) (t : Transcript)
  | confirmAck (pairingId : String) (t : Transcript)
  | pairError (pairingId : String) (code : ErrCode)
  | cancel (pairingId : String) (t : Transcript)
  | tReq (pairingId : String) (t : Transcript)
  | tProof (pairingId : String) (t : Transcript)
  | tCommit (pairingId : String) (t : Transcript)
  | tCommitAck (pairingId : String) (t : Transcript)
deriving DecidableEq, Repr

/-- An envelope in flight; `from`/`to` are machine uuids. The network may delay,
reorder, drop (never deliver) and replay (dup) envelopes, but cannot forge one:
envelopes enter only through send steps that set `from` to the sender. -/
structure Envelope where
  src : String
  dst : String
  msg : Msg
deriving DecidableEq, Repr

/-- The global state: both machines, the network, the clock, and the freshness
registries (mirroring randomBase64Url(16) freshness for pairing IDs and nonces). -/
structure GlobalState where
  I : MachineState
  R : MachineState
  net : List Envelope
  clock : Nat
  usedPids : List String
  usedNonces : List String
  -- service.ts FederationServiceOptions.timeouts: pendingMs and confirmRetryMs
  pendingTtl : Nat
  confirmRetry : Nat
deriving DecidableEq, Repr

namespace GlobalState

def machine (s : GlobalState) : Side → MachineState
  | .I => s.I
  | .R => s.R

def updateMachine (s : GlobalState) (side : Side) (m : MachineState) : GlobalState :=
  match side with
  | .I => { s with I := m }
  | .R => { s with R := m }

def uuidOf (s : GlobalState) (side : Side) : String := (s.machine side).uuid

def peerUuidOf (s : GlobalState) (side : Side) : String := (s.machine side.peer).uuid

end GlobalState

/-- The initial state: two machines with distinct uuids, empty everything. -/
def initialState (uuidI uuidR : String) : GlobalState :=
  let empty : MachineState :=
    { uuid := ""
      pendings := []
      actives := []
      seenPairingIds := []
      rejectedHere := []
      windowUntil := 0
      outgoing := []
      incoming := []
      loops := []
      transportSnap := none
      outcomes := []
      answerLog := []
      rejectLog := []
      expireLog := []
      pairingIndex := [] }
  { I := { empty with uuid := uuidI }
    R := { empty with uuid := uuidR }
    net := []
    clock := 0
    usedPids := []
    usedNonces := []
    pendingTtl := 600000
    confirmRetry := 1000 }

/-- List lookup by index (core `List.get?` is unavailable without Mathlib). -/
def listGet? {α : Type} (l : List α) (idx : Nat) : Option α :=
  match l, idx with
  | [], _ => none
  | x :: _, 0 => some x
  | _ :: xs, i + 1 => listGet? xs i

/-- Remove the element at an index. -/
def listRemoveIdx {α : Type} (l : List α) (idx : Nat) : List α :=
  match l, idx with
  | [], _ => []
  | _ :: xs, 0 => xs
  | x :: xs, i + 1 => x :: listRemoveIdx xs i
