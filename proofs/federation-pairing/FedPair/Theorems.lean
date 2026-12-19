import FedPair.Basic
import FedPair.Store
import FedPair.Service
import FedPair.Step

/-!
## Theorems

The pairing consent rule, stated over every reachable state of the model.
`Reachable false` is the fixed implementation; `Reachable true` models the
pre-fix `activate` (theorem 5). Proofs are filled in below the statements.
-/

namespace Proofs

open Store Service Step GlobalState

/-- The operator of machine `m` answered (accepted) transcript `t` at some point. -/
def Answered (m : MachineState) (t : Transcript) : Prop :=
  ∃ g : Grants, (t, g) ∈ m.answerLog

/-- The operator's latest answer for `t` (answerLog is newest-first). -/
def lastAnswer (m : MachineState) (t : Transcript) : Option Grants :=
  match m.answerLog.find? (fun e => e.1 == t) with
  | some e => some e.2
  | none => none

/-- `t` was recorded in the pairing index (every created pending is). -/
def inIndex (m : MachineState) (t : Transcript) : Prop :=
  ∃ pid, (pid, t) ∈ m.pairingIndex

/-- The machine with uuid `u` (uuids are distinct in every reachable state). -/
def machineOf (s : GlobalState) (u : String) : MachineState :=
  if u = s.I.uuid then s.I else s.R

/-- Signature/tag consistency of an in-flight envelope: `src` is the identity
the message claims (modeled signature verification). -/
def MsgConsistent (env : Envelope) : Prop :=
  match env.msg with
  | .start _ _ i => env.src = i
  | .response _ _ r => env.src = r
  | .reveal _ _ => True
  | .revealAck _ t => env.src = t.responder
  | .confirm _ t => env.src = t.initiator
  | .confirmAck _ _ => True
  | .pairError _ _ => True
  | .cancel _ t => env.src = t.initiator ∨ env.src = t.responder
  | .tReq _ t => env.src = t.initiator
  | .tProof _ t => env.src = t.responder
  | .tCommit _ t => env.src = t.initiator
  | .tCommitAck _ t => env.src = t.responder

/-- A pending's role matches the machine holding it. -/
def RoleUuid (s : GlobalState) (side : Side) (p : Pending) : Prop :=
  match p.role with
  | .initiator => p.transcript.initiator = s.uuidOf side ∧ p.transcript.responder = s.uuidOf side.peer
  | .responder => p.transcript.responder = s.uuidOf side ∧ p.transcript.initiator = s.uuidOf side.peer

/--
The master invariant, held by every reachable state of the fixed model.
Conjuncts marked (T1)/(T2)/(T3) are the theorem statements themselves; the rest
are supporting invariants the induction needs.
-/
structure Inv (s : GlobalState) : Prop where
  uuidNe : s.I.uuid ≠ s.R.uuid
  netUuids : ∀ env ∈ s.net,
    (env.src = s.I.uuid ∨ env.src = s.R.uuid) ∧ (env.dst = s.I.uuid ∨ env.dst = s.R.uuid) ∧ env.src ≠ env.dst
  msgConsistent : ∀ env ∈ s.net, MsgConsistent env
  tReqDst : ∀ env ∈ s.net, ∀ pid t, env.msg = .tReq pid t → env.dst = t.responder
  tCommitDst : ∀ env ∈ s.net, ∀ pid t, env.msg = .tCommit pid t → env.dst = t.responder
  pendPidDistinct : ∀ side, List.Pairwise (fun a b : Pending => a.transcript.pairingId ≠ b.transcript.pairingId) (s.machine side).pendings
  activePeerDistinct : ∀ side, List.Pairwise (fun a b : Active => a.peerUuid ≠ b.peerUuid) (s.machine side).actives
  activeNoPending : ∀ side, ∀ a ∈ (s.machine side).actives, ∀ p ∈ (s.machine side).pendings, a.transcript ≠ p.transcript
  pendingInIndex : ∀ side, ∀ p ∈ (s.machine side).pendings, inIndex (s.machine side) p.transcript
  activeInIndex : ∀ side, ∀ a ∈ (s.machine side).actives, inIndex (s.machine side) a.transcript
  logInIndex : ∀ side, (∀ t ∈ (s.machine side).rejectLog, inIndex (s.machine side) t) ∧
    (∀ t ∈ (s.machine side).expireLog, inIndex (s.machine side) t)
  roleUuid : ∀ side, ∀ p ∈ (s.machine side).pendings, RoleUuid s side p
  acceptedLatest : ∀ side, ∀ p ∈ (s.machine side).pendings, ∀ g : Grants,
    p.accepted = some g → lastAnswer (s.machine side) p.transcript = some g
  respConfirmAnswered : ∀ side, ∀ p ∈ (s.machine side).pendings,
    p.role = .responder → p.remoteConfirmReceived → Answered (s.machine side.peer) p.transcript
  netConfirmAnswered : ∀ env ∈ s.net, ∀ pid t, env.msg = .confirm pid t → Answered (machineOf s env.src) t
  netCommitAckAnswered : ∀ env ∈ s.net, ∀ pid t, env.msg = .tCommitAck pid t → Answered (machineOf s env.src) t
  snapFacts : ∀ side, ∀ t copy, (s.machine side).transportSnap = some (t, copy) →
    copy.transcript = t ∧
    (copy.role = .responder → copy.remoteConfirmReceived ∧
      Answered (s.machine side) t ∧ Answered (s.machine side.peer) t ∧
      t.responder = s.uuidOf side ∧ t.initiator = s.uuidOf side.peer) ∧
    (copy.role = .initiator → t.initiator = s.uuidOf side ∧ t.responder = s.uuidOf side.peer)
  -- (T1) mutual consent
  activesAnswered : ∀ side, ∀ a ∈ (s.machine side).actives, Answered s.I a.transcript ∧ Answered s.R a.transcript
  -- (T2) own access
  activesAcl : ∀ side, ∀ a ∈ (s.machine side).actives,
    ∃ g : Grants, lastAnswer (s.machine side) a.transcript = some g ∧ a.acl = aclOf g
  -- (T3) no residue
  noResidue : ∀ side, ∀ t : Transcript,
    (t ∈ (s.machine side).rejectLog ∨ t ∈ (s.machine side).expireLog ∨
      ∃ p ∈ (s.machine side).pendings, p.transcript = t ∧ isExpired p s.clock) →
    ((∀ p ∈ (s.machine side).pendings, p.transcript = t → isExpired p s.clock) ∧
      (∀ a ∈ (s.machine side).actives, a.transcript ≠ t))

end Proofs
