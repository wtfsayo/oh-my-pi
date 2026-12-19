import FedPair.Basic
import FedPair.Store

/-!
## Service mirrors (packages/coding-agent/src/irc/federation/service.ts)

One Lean function per implementation function that changes pairing state,
branch for branch, each named after the TypeScript function it mirrors.
Every function takes the global state and returns `Option GlobalState`:
`none` means the step is not enabled (gate fails); `some s'` is the result.
Handler "throws" are modeled as the `pair_error` reply the socket layer
would send (service.ts:1449-1457, 1644-1652); throws that abort an operator
call (`requestPair`, `acceptPair`, `rejectPair`) leave the pairing state
unchanged, which is what the model records.
-/

namespace Service

open Store GlobalState

/-- Append an outgoing envelope to the network. -/
def send (s : GlobalState) (src dst : String) (msg : Msg) : GlobalState :=
  { s with net := s.net ++ [{ src := src, dst := dst, msg := msg }] }

/-- Consume the envelope at `idx` (the channel read). -/
def consume (s : GlobalState) (idx : Nat) : GlobalState :=
  { s with net := listRemoveIdx s.net idx }

/-- The side whose uuid is `u`, if any. -/
def sideOfUuid (s : GlobalState) (u : String) : Option Side :=
  if s.I.uuid == u then some .I
  else if s.R.uuid == u then some .R
  else none

/-- Replace the loop with the given pairingId, if present. -/
def mapLoop (m : MachineState) (pairingId : String) (f : ConfirmLoop → ConfirmLoop) : MachineState :=
  { m with loops := m.loops.map (fun l => if l.pairingId == pairingId then f l else l) }

/-- Set `remoteConfirmReceived` on the stored pending with the given pairingId. -/
def setRemoteConfirmReceived (m : MachineState) (pairingId : String) : MachineState :=
  { m with pendings := m.pendings.map (fun p =>
    if p.transcript.pairingId == pairingId then { p with remoteConfirmReceived := true } else p) }

/-- Record an outcome (newest first), mirroring `#recordOutcome`/`#remember`
(service.ts:1285-1292). The TS map is bounded (MAX_REMEMBERED_PAIRINGS = 256,
service.ts:106) and keyed by pairingId; the model is unbounded and keyed by
transcript (see the report). -/
def recordOutcome (m : MachineState) (t : Transcript) (o : Outcome) : MachineState :=
  { m with outcomes := (t, o) :: m.outcomes }

/-! ### Operator actions -/

/-- service.ts:644-652 `openPairingWindow`. -/
def openPairingWindow (s : GlobalState) (side : Side) (duration : Nat) : Option GlobalState :=
  let m := s.machine side
  some (s.updateMachine side { m with windowUntil := s.clock + duration })

/-- service.ts:668-700 `requestPair`, head: pick a fresh pairingId and nonce,
open the exchange and send `pair_start`. Freshness mirrors randomBase64Url(16).
The four frames are modeled as network messages with continuations, so the
rest of `requestPair` lives in `handleResponse`/`handleRevealAck` below. -/
def requestPair (s : GlobalState) (side : Side) (pairingId initiatorNonce : String) : Option GlobalState :=
  if s.usedPids.contains pairingId then none
  else if s.usedNonces.contains initiatorNonce then none
  else
    let m := s.machine side
    let peer := s.peerUuidOf side
    let out : Outgoing :=
      { pairingId := pairingId
        initiatorNonce := initiatorNonce
        startedAt := s.clock
        phase := .awaitResponse }
    let s1 := s.updateMachine side { m with outgoing := out :: m.outgoing }
    let s2 := { s1 with usedPids := pairingId :: s1.usedPids, usedNonces := initiatorNonce :: s1.usedNonces }
    some (send s2 m.uuid peer (.start pairingId initiatorNonce m.uuid))

/-- service.ts:740-755 `acceptPair`: record the local operator's yes and the
access it grants; on the initiator, start the background confirm loop.
The stored-transcript fingerprint check (service.ts:746-748) is cryptography
and omitted. A throw ("Unknown or expired pairing") leaves pairing state
unchanged, so a refused accept is the identity step. -/
def acceptPair (s : GlobalState) (side : Side) (pairingId : String) (grants : Grants) : Option GlobalState :=
  let m := s.machine side
  match getPending m pairingId s.clock with
  | none => some s
  | some p =>
    match acceptPending m pairingId grants with
    | none => some s
    | some m1 =>
      let m2 := { m1 with answerLog := (p.transcript, grants) :: m1.answerLog }
      let m3 :=
        if p.role == .initiator && !m2.loops.any (fun l => l.pairingId == pairingId) then
          -- service.ts:753-754 `#startConfirmLoop` (with its has-check, service.ts:1351-1353)
          { m2 with loops := { pairingId := pairingId, transcript := p.transcript, phase := .ready } :: m2.loops }
        else m2
      some (s.updateMachine side m3)

/-- service.ts:757-783 `rejectPair`: record the local no, drop the pending,
remember the rejection (responder) and push a signed `pair_cancel`.
The read-then-settle race (service.ts:761-766: activation may win the lock
between the read and the delete) collapses to the same pairing states under
atomic steps: either the pending is live and the reject lands, or it is gone
and the reject is the identity step (the TS throws in both cases).
The cancel push is awaited in the TS and its failure ignored
(service.ts:778-782); in the model the envelope simply sits in the network. -/
def rejectPair (s : GlobalState) (side : Side) (pairingId : String) : Option GlobalState :=
  let m := s.machine side
  match getPending m pairingId s.clock with
  | none => some s
  | some p =>
    let (m1, removed) := deletePending m pairingId
    if !removed then some s
    else
      let m2 := recordOutcome m1 p.transcript .rejectedLocal
      let m3 := { m2 with rejectLog := p.transcript :: m2.rejectLog }
      let m4 :=
        if p.role == .responder then
          -- service.ts:768: the responder remembers the rejection so the next confirm gets pair_rejected
          { m3 with rejectedHere := p.transcript :: m3.rejectedHere }
        else m3
      let s1 := s.updateMachine side m4
      some (send s1 m.uuid (pendingPeerUuid p) (.cancel pairingId p.transcript))

/-! ### Handshake frames -/

/-- service.ts:1472-1495 `#handleStart`, head: window check, self-pair check,
replay-cache check, then answer the commitment with a fresh nonce.
Omitted branches: the rate limit (service.ts:1477-1480) and
`assertNoActiveKeyConflict` (service.ts:1483) — environmental/ key material.
`nonceR` is the responder's random nonce (randomBase64Url(16)); the gate
mirrors its freshness. -/
def handleStart (s : GlobalState) (idx : Nat) (nonceR : String) : Option GlobalState :=
  match listGet? s.net idx with
  | none => none
  | some env =>
    match env.msg with
    | .start pairingId nonceI initiator =>
      match sideOfUuid s env.dst with
      | none => none
      | some side =>
        if s.usedNonces.contains nonceR then none
        else
          let m := s.machine side
          let s1 := consume s idx
          if s.clock >= m.windowUntil then
            -- PairingError(PAIR_ERROR.closed) -> pair_error "pairing_closed"
            some (send s1 m.uuid env.src (.pairError pairingId .closed))
          else if initiator == m.uuid then
            some (send s1 m.uuid env.src (.pairError pairingId .pairingRejected))
          else if m.seenPairingIds.any (fun e => e.1 == pairingId && s.clock < e.2) then
            -- store.ts:281-284 `hasSeenPairing`
            some (send s1 m.uuid env.src (.pairError pairingId .pairingRejected))
          else
            let inc : Incoming :=
              { pairingId := pairingId
                initiatorNonce := nonceI
                responderNonce := nonceR
                initiatorUuid := initiator }
            let s2 := s1.updateMachine side { m with incoming := inc :: m.incoming }
            let s3 := { s2 with usedNonces := nonceR :: s2.usedNonces }
            some (send s3 m.uuid env.src (.response pairingId nonceR m.uuid))
    | _ => none

/-- service.ts:700-712 `requestPair`, middle: verify the `pair_response` and
send `pair_reveal`. A throw aborts the operator call: the continuation is
 dropped and no pending is created. -/
def handleResponse (s : GlobalState) (idx : Nat) : Option GlobalState :=
  match listGet? s.net idx with
  | none => none
  | some env =>
    match env.msg with
    | .response pairingId nonceR responder =>
      match sideOfUuid s env.dst with
      | none => none
      | some side =>
        let m := s.machine side
        match m.outgoing.find? (fun o => o.pairingId == pairingId && o.phase == .awaitResponse) with
        | none => some (consume s idx) -- unsolicited frame: no continuation, no-op
        | some out =>
          let s1 := consume s idx
          if responder == m.uuid then
            -- "Cannot pair a machine with itself": requestPair throws
            some (s1.updateMachine side { m with outgoing := m.outgoing.filter (fun o => o.pairingId != pairingId) })
          else
            let m' := { m with outgoing := m.outgoing.map (fun o =>
              if o.pairingId == pairingId then { o with phase := .awaitAck nonceR responder } else o) }
            let s2 := s1.updateMachine side m'
            some (send s2 m.uuid env.src (.reveal pairingId out.initiatorNonce))
    | _ => none

/-- service.ts:1496-1515 `#handleStart`, tail: check the revealed nonce against
the commitment, build the transcript, record the pending (responder) and sign
the `pair_reveal_ack`. The commitment check is modeled as nonce equality
(cryptography omitted). -/
def handleReveal (s : GlobalState) (idx : Nat) : Option GlobalState :=
  match listGet? s.net idx with
  | none => none
  | some env =>
    match env.msg with
    | .reveal pairingId nonceI =>
      match sideOfUuid s env.dst with
      | none => none
      | some side =>
        let m := s.machine side
        match m.incoming.find? (fun i => i.pairingId == pairingId) with
        | none => some (consume s idx) -- unsolicited frame: no-op
        | some inc =>
          let s1 := consume s idx
          if nonceI != inc.initiatorNonce then
            -- "Pairing reveal does not match its commitment"
            some (send s1 m.uuid env.src (.pairError pairingId .pairingRejected))
          else
            let t : Transcript :=
              { pairingId := pairingId
                initiatorNonce := nonceI
                responderNonce := inc.responderNonce
                initiator := inc.initiatorUuid
                responder := m.uuid }
            match createPending m t .responder s.clock s.pendingTtl with
            | none =>
              -- `#createPending` throw -> socket catch -> pair_error "pairing_rejected"
              some (send s1 m.uuid env.src (.pairError pairingId .pairingRejected))
            | some (m1, superseded) =>
              let m2 := { m1 with incoming := m1.incoming.filter (fun i => i.pairingId != pairingId) }
              let m3 := superseded.foldl (fun m (e : Transcript × String) => recordOutcome m e.1 (.superseded e.2)) m2
              let s2 := s1.updateMachine side m3
              some (send s2 m.uuid env.src (.revealAck pairingId t))
    | _ => none

/-- service.ts:713-738 `requestPair`, tail: verify the `pair_reveal_ack`
(transcript hash and responder signature are modeled as transcript equality
and `env.src`), then record the pending (initiator), dated from before the
responder recorded it (service.ts:736-738). -/
def handleRevealAck (s : GlobalState) (idx : Nat) : Option GlobalState :=
  match listGet? s.net idx with
  | none => none
  | some env =>
    match env.msg with
    | .revealAck pairingId t =>
      match sideOfUuid s env.dst with
      | none => none
      | some side =>
        let m := s.machine side
        match m.outgoing.find? (fun o => o.pairingId == pairingId) with
        | none => some (consume s idx)
        | some out =>
          match out.phase with
          | .awaitResponse => some (consume s idx)
          | .awaitAck nonceR responderUuid =>
            let s1 := consume s idx
            let expected : Transcript :=
              { pairingId := pairingId
                initiatorNonce := out.initiatorNonce
                responderNonce := nonceR
                initiator := m.uuid
                responder := responderUuid }
            let abort := s1.updateMachine side { m with outgoing := m.outgoing.filter (fun o => o.pairingId != pairingId) }
            if t != expected then some abort -- "Responder transcript hash mismatch"
            else if env.src != responderUuid then some abort -- "Invalid responder pairing signature"
            else
              match createPending m t .initiator out.startedAt s.pendingTtl with
              | none => some abort
              | some (m1, superseded) =>
                let m2 := { m1 with outgoing := m1.outgoing.filter (fun o => o.pairingId != pairingId) }
                let m3 := superseded.foldl (fun m (e : Transcript × String) => recordOutcome m e.1 (.superseded e.2)) m2
                some (s1.updateMachine side m3)
    | _ => none

/-! ### Confirm loop (initiator) -/

/-- service.ts:1364-1394 `#runConfirmLoop` iteration + 1396-1424 `#sendConfirm`,
head: send `pair_confirm` while the responder has not acked.
The TS loop is started only by `acceptPair` (or a restart with `accepted` set,
service.ts:620-622), and `accepted` is never cleared while the pending exists,
so gating the send on the stored `accepted` mirrors the loop's reachable
sends; the read-then-send race window is collapsed by atomic steps (see report). -/
def sendConfirm (s : GlobalState) (side : Side) (pairingId : String) : Option GlobalState :=
  let m := s.machine side
  match m.loops.find? (fun l => l.pairingId == pairingId) with
  | none => none
  | some loop =>
    let due :=
      match loop.phase with
      | .ready => true
      | .retryAt t => s.clock >= t
      | _ => false
    if !due then none
    else
      match getPending m pairingId s.clock with
      | none => none -- the loop top exits; `loopExit` settles it
      | some p =>
        if p.role != .initiator || p.accepted.isNone || p.remoteConfirmReceived then none
        else
          let m' := mapLoop m pairingId (fun l => { l with phase := .awaiting s.clock })
          let s1 := s.updateMachine side m'
          some (send s1 m.uuid p.transcript.responder (.confirm pairingId p.transcript))

/-- service.ts:1517-1561 `#handleConfirm` (responder), branch for branch. -/
def handleConfirm (s : GlobalState) (idx : Nat) : Option GlobalState :=
  match listGet? s.net idx with
  | none => none
  | some env =>
    match env.msg with
    | .confirm pairingId t =>
      match sideOfUuid s env.dst with
      | none => none
      | some side =>
        let m := s.machine side
        let s1 := consume s idx
        if m.rejectedHere.any (fun r => r.pairingId == pairingId && r == t) then
          some (send s1 m.uuid env.src (.pairError pairingId .pairRejected))
        else
          match getPending m pairingId s.clock with
          | none => some (send s1 m.uuid env.src (.pairError pairingId .pairingRejected))
          | some p =>
            if p.role != .responder then
              some (send s1 m.uuid env.src (.pairError pairingId .pairingRejected))
            else if p.transcript != t then
              some (send s1 m.uuid env.src (.pairError pairingId .pairingRejected))
            else if env.src != p.transcript.initiator then
              some (send s1 m.uuid env.src (.pairError pairingId .pairingRejected))
            else if p.accepted.isNone then
              some (send s1 m.uuid env.src (.pairError pairingId .approvalRequired))
            else
              let m' := setRemoteConfirmReceived m pairingId
              let s2 := s1.updateMachine side m'
              some (send s2 m.uuid env.src (.confirmAck pairingId t))
    | _ => none

/-- service.ts:1396-1424 `#sendConfirm`, tail: process the `pair_confirm_ack`.
The TS checks the ack against the loop's copy of the pending and then calls
`updatePending` (which throws if the pending is gone); the atomic model reads
the stored pending once — same pairing states (see report). -/
def handleConfirmAck (s : GlobalState) (idx : Nat) : Option GlobalState :=
  match listGet? s.net idx with
  | none => none
  | some env =>
    match env.msg with
    | .confirmAck pairingId t =>
      match sideOfUuid s env.dst with
      | none => none
      | some side =>
        let m := s.machine side
        match m.loops.find? (fun l => l.pairingId == pairingId) with
        | none => some (consume s idx)
        | some loop =>
          match loop.phase with
          | .awaiting _ =>
            let s1 := consume s idx
            let retry := s1.updateMachine side (mapLoop m pairingId (fun l => { l with phase := .retryAt (s.clock + s.confirmRetry) }))
            match getPending m pairingId s.clock with
            | none => some retry -- updatePending throws -> not a PairingError -> retry
            | some q =>
              if q.transcript != t then some retry -- "Invalid pair_confirm_ack" -> retry
              else
                let m' := mapLoop (setRemoteConfirmReceived m pairingId) pairingId (fun l => { l with phase := .transport })
                some (s1.updateMachine side m')
          | _ => some (consume s idx)
    | _ => none

/-- service.ts:1376-1392 `#runConfirmLoop` catch: a `pair_error` reply settles
the pairing (pair_rejected -> rejected by remote, anything else but
approval_required -> failed) or retries (approval_required). A `pair_error`
answering a handshake frame aborts `requestPair` (service.ts:703, 717). -/
def handlePairError (s : GlobalState) (idx : Nat) : Option GlobalState :=
  match listGet? s.net idx with
  | none => none
  | some env =>
    match env.msg with
    | .pairError pairingId code =>
      match sideOfUuid s env.dst with
      | none => none
      | some side =>
        let m := s.machine side
        let s1 := consume s idx
        if m.outgoing.any (fun o => o.pairingId == pairingId) then
          some (s1.updateMachine side { m with outgoing := m.outgoing.filter (fun o => o.pairingId != pairingId) })
        else
          match m.loops.find? (fun l => l.pairingId == pairingId) with
          | none => some s1
          | some loop =>
            if code == .approvalRequired then
              some (s1.updateMachine side (mapLoop m pairingId (fun l => { l with phase := .retryAt (s.clock + s.confirmRetry) })))
            else
              let (m1, removed) := deletePending m pairingId
              let m2 :=
                if removed then
                  recordOutcome m1 loop.transcript (if code == .pairRejected then .rejectedRemote else .failed)
                else m1
              let m3 := { m2 with loops := m2.loops.filter (fun l => l.pairingId != pairingId) }
              some (s1.updateMachine side m3)
    | _ => none

/-- service.ts:1363-1371 `#runConfirmLoop` top when the pending is gone, and
1393 the retry sleep: re-iterate or exit. -/
def loopExit (s : GlobalState) (side : Side) (pairingId : String) : Option GlobalState :=
  let m := s.machine side
  if !m.loops.any (fun l => l.pairingId == pairingId) then none
  else if (getPending m pairingId s.clock).isSome then none
  else
    let m1 :=
      if hasExpiredPending m pairingId s.clock then
        match m.pendings.find? (fun p => p.transcript.pairingId == pairingId) with
        | none => m
        | some p =>
          let (m2, _) := deletePending m pairingId
          let m3 := recordOutcome m2 p.transcript .expired
          { m3 with expireLog := p.transcript :: m3.expireLog }
      else m
    some (s.updateMachine side { m1 with loops := m1.loops.filter (fun l => l.pairingId != pairingId) })

/-- service.ts:1393 `await Bun.sleep(retryMs)` then re-iterate: a confirm whose
reply never arrived (network failure/drop) or a settled retry timer fires again.
Mirrors the loop re-reading the pending: ack received -> transport, else resend. -/
def loopRetry (s : GlobalState) (side : Side) (pairingId : String) : Option GlobalState :=
  let m := s.machine side
  match m.loops.find? (fun l => l.pairingId == pairingId) with
  | none => none
  | some loop =>
    let due :=
      match loop.phase with
      | .awaiting sentAt => s.clock >= sentAt + s.confirmRetry
      | .retryAt t => s.clock >= t
      | _ => false
    if !due then none
    else
      let next : LoopPhase :=
        match getPending m pairingId s.clock with
        | some p => if p.remoteConfirmReceived then .transport else .ready
        | none => .ready
      some (s.updateMachine side (mapLoop m pairingId (fun l => { l with phase := next })))

/-! ### Transport (mTLS proofs collapsed; see the report) -/

/-- service.ts:1759-1778 `#establishTransport`, head: dial the responder and
send the transport challenge. The snapshot is the caller's copy of the pending
— the copy the OLD `activate` trusted (theorem 5). -/
def establishTransport (s : GlobalState) (side : Side) (pairingId : String) : Option GlobalState :=
  let m := s.machine side
  match m.loops.find? (fun l => l.pairingId == pairingId) with
  | none => none
  | some loop =>
    if loop.phase != .transport then none
    else
      match getPending m pairingId s.clock with
      | none => none
      | some p =>
        let m' := { m with transportSnap := some (p.transcript, p) }
        let s1 := s.updateMachine side m'
        some (send s1 m.uuid p.transcript.responder (.tReq pairingId p.transcript))

/-- service.ts:1658-1703 `#handleTransport` (responder), head and
`#respondToTransport` (1717-1744) collapsed: gates on the stored pending, then
answer with the transport proof. The replay path (service.ts:1662-1676) answers
when the pending is gone but the active record exists. -/
def handleTransport (s : GlobalState) (idx : Nat) : Option GlobalState :=
  match listGet? s.net idx with
  | none => none
  | some env =>
    match env.msg with
    | .tReq pairingId t =>
      match sideOfUuid s env.dst with
      | none => none
      | some side =>
        let m := s.machine side
        let s1 := consume s idx
        match getPending m pairingId s.clock with
        | none =>
          match getActiveByPairing m pairingId t with
          | none => some (send s1 m.uuid env.src (.pairError pairingId .federationRejected))
          | some a =>
            if env.src != a.peerUuid then
              some (send s1 m.uuid env.src (.pairError pairingId .federationRejected))
            else
              -- replay path: answer the proofs against the stored binding; the
              -- snapshot lets the commit step reach activate's early-return branch
              let replayCopy : Pending :=
                { transcript := t, role := .responder, createdAt := 0, expiresAt := 0,
                  accepted := none, remoteConfirmReceived := false }
              let s2 := s1.updateMachine side { m with transportSnap := some (t, replayCopy) }
              some (send s2 m.uuid env.src (.tProof pairingId t))
        | some p =>
          if p.role != .responder then
            some (send s1 m.uuid env.src (.pairError pairingId .federationRejected))
          else if env.src != p.transcript.initiator then
            some (send s1 m.uuid env.src (.pairError pairingId .federationRejected))
          else if p.accepted.isNone || !p.remoteConfirmReceived then
            some (send s1 m.uuid env.src (.pairError pairingId .federationRejected))
          else if p.transcript != t then
            some (send s1 m.uuid env.src (.pairError pairingId .federationRejected))
          else
            let s2 := s1.updateMachine side { m with transportSnap := some (t, p) }
            some (send s2 m.uuid env.src (.tProof pairingId t))
    | _ => none

/-- service.ts:1779-1795 `#establishTransport`, middle: verify the responder's
proof (modeled as `env.src` and transcript equality) and send the commit.
A verification failure is not a PairingError, so the loop retries
(service.ts:1389-1391). -/
def handleTransportProof (s : GlobalState) (idx : Nat) : Option GlobalState :=
  match listGet? s.net idx with
  | none => none
  | some env =>
    match env.msg with
    | .tProof pairingId t =>
      match sideOfUuid s env.dst with
      | none => none
      | some side =>
        let m := s.machine side
        match m.transportSnap with
        | none => some (consume s idx)
        | some (t', _) =>
          if t' != t then some (consume s idx)
          else
            let s1 := consume s idx
            if env.src != t.responder then
              let m' := { m with transportSnap := none }
              let m'' := mapLoop m' pairingId (fun l => { l with phase := .retryAt (s.clock + s.confirmRetry) })
              some (s1.updateMachine side m'')
            else
              some (send s1 m.uuid env.src (.tCommit pairingId t))
    | _ => none

/-- service.ts:1704-1715 `#handleTransport` (responder), tail: verify the
initiator's commit, then `store.activate` with the snapshot copy and write the
server commit. `old` selects the pre-fix `activate` (theorem 5). -/
def handleTransportCommit (s : GlobalState) (idx : Nat) (old : Bool) : Option GlobalState :=
  match listGet? s.net idx with
  | none => none
  | some env =>
    match env.msg with
    | .tCommit pairingId t =>
      match sideOfUuid s env.dst with
      | none => none
      | some side =>
        let m := s.machine side
        match m.transportSnap with
        | none => some (consume s idx)
        | some (t', copy) =>
          if t' != t then some (consume s idx)
          else
            let s1 := consume s idx
            if env.src != t.initiator then
              some (send (s1.updateMachine side { m with transportSnap := none }) m.uuid env.src
                (.pairError pairingId .federationRejected))
            else
              let act := if old then activateOld m copy t.initiator s.clock else activate m copy t.initiator s.clock
              match act with
              | none =>
                some (send (s1.updateMachine side { m with transportSnap := none }) m.uuid env.src
                  (.pairError pairingId .federationRejected))
              | some (m1, _) =>
                let m2 := recordOutcome { m1 with transportSnap := none } t .active
                let s2 := s1.updateMachine side m2
                some (send s2 m.uuid env.src (.tCommitAck pairingId t))
    | _ => none

/-- service.ts:1796-1886 `#establishTransport`, tail: verify the server commit,
update the pending, then `store.activate`. `old` selects the pre-fix `activate`. -/
def handleTransportCommitAck (s : GlobalState) (idx : Nat) (old : Bool) : Option GlobalState :=
  match listGet? s.net idx with
  | none => none
  | some env =>
    match env.msg with
    | .tCommitAck pairingId t =>
      match sideOfUuid s env.dst with
      | none => none
      | some side =>
        let m := s.machine side
        match m.transportSnap with
        | none => some (consume s idx)
        | some (t', _) =>
          if t' != t then some (consume s idx)
          else
            let s1 := consume s idx
            let retry :=
              let m' := { m with transportSnap := none }
              s1.updateMachine side (mapLoop m' pairingId (fun l => { l with phase := .retryAt (s.clock + s.confirmRetry) }))
            if env.src != t.responder then some retry
            else
              match getPending m pairingId s.clock with
              | none => some retry -- updatePending throws -> retry
              | some q =>
                let act := if old then activateOld m q t.responder s.clock else activate m q t.responder s.clock
                match act with
                | none => some retry -- activate throws -> not a PairingError -> retry
                | some (m1, _) =>
                  let m2 := recordOutcome { m1 with transportSnap := none } t .active
                  let m3 := { m2 with loops := m2.loops.filter (fun l => l.pairingId != pairingId) }
                  some (s1.updateMachine side m3)
    | _ => none

/-! ### Cancel -/

/-- service.ts:1563-1595 `#handleCancel`, branch for branch. The `pair_error`
reply the TS returns is omitted: the sender ignores it (service.ts:778-782),
so it changes no pairing state. The read-then-settle race (activation winning
the lock between the read and the delete) collapses under atomic steps. -/
def handleCancel (s : GlobalState) (idx : Nat) : Option GlobalState :=
  match listGet? s.net idx with
  | none => none
  | some env =>
    match env.msg with
    | .cancel pairingId t =>
      match sideOfUuid s env.dst with
      | none => none
      | some side =>
        let m := s.machine side
        let s1 := consume s idx
        match getPending m pairingId s.clock with
        | some p =>
          if p.transcript != t then
            some (send s1 m.uuid env.src (.pairError pairingId .pairingRejected))
          else if env.src != pendingPeerUuid p then
            some (send s1 m.uuid env.src (.pairError pairingId .pairingRejected))
          else
            let (m1, removed) := deletePending m pairingId
            let m2 := if removed then recordOutcome m1 t .rejectedRemote else m1
            some (s1.updateMachine side m2)
        | none =>
          match getActiveByPairing m pairingId t with
          | none => some (send s1 m.uuid env.src (.pairError pairingId .pairingRejected))
          | some a =>
            if env.src != a.peerUuid then
              some (send s1 m.uuid env.src (.pairError pairingId .pairingRejected))
            else
              let (m1, _) := removeActiveByPairing m pairingId t
              some (s1.updateMachine side (recordOutcome m1 t .rejectedRemote))
    | _ => none

/-! ### Expiry sweep -/

/-- service.ts:1338-1349 `#sweepExpiredPending`, one iteration: settle one
expired pending as expired. -/
def sweepExpiredPending (s : GlobalState) (side : Side) (pairingId : String) : Option GlobalState :=
  let m := s.machine side
  match m.pendings.find? (fun p => p.transcript.pairingId == pairingId && isExpired p s.clock) with
  | none => none
  | some p =>
    let (m1, _) := deletePending m pairingId
    let m2 := recordOutcome m1 p.transcript .expired
    some (s.updateMachine side { m2 with expireLog := p.transcript :: m2.expireLog })

/-! ### Read-only mirror -/

/-- service.ts:785-793 `pairingOutcome`, keyed by transcript (see `Outcome`).
The TS `#settling` set is omitted: atomic steps leave no window between the
store drop and the outcome landing. -/
def pairingOutcome (m : MachineState) (t : Transcript) (clock : Nat) : Outcome :=
  match m.outcomes.find? (fun e => e.1 == t) with
  | some e => e.2
  | none =>
    if m.pendings.any (fun p => p.transcript == t && !isExpired p clock) then .pending
    else if m.actives.any (fun a => a.transcript == t) then .active
    else if m.pendings.any (fun p => p.transcript == t && isExpired p clock) then .expired
    else .failed

end Service
