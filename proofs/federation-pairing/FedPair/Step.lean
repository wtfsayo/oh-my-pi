import FedPair.Basic
import FedPair.Store
import FedPair.Service

/-!
## Transition system

`step? old s l` is the single source of truth for both the proofs and the
executable: `old = false` models the fixed implementation, `old = true` the
pre-fix `activate` (theorem 5). `Reachable old s` holds for every state
reachable from the initial state under any interleaving of operator actions,
message deliveries, network replays and clock ticks.
-/

namespace Step

open Store Service GlobalState

/-- Step labels. Operator actions carry their inputs; `deliverStart` carries
the responder's fresh nonce (randomBase64Url(16) in the implementation). -/
inductive Label where
  | openWindow (side : Side) (duration : Nat)
  | requestPair (side : Side) (pairingId initiatorNonce : String)
  | opAccept (side : Side) (pairingId : String) (grants : Grants)
  | opReject (side : Side) (pairingId : String)
  | deliverStart (idx : Nat) (nonceR : String)
  | deliver (idx : Nat)
  | dup (idx : Nat)
  | confirmSend (side : Side) (pairingId : String)
  | transportStart (side : Side) (pairingId : String)
  | loopRetry (side : Side) (pairingId : String)
  | loopExit (side : Side) (pairingId : String)
  | sweep (side : Side) (pairingId : String)
  | tick (dt : Nat)
deriving DecidableEq, Repr

/-- The transition function. `none`: the step is not enabled. -/
def step? (old : Bool) (s : GlobalState) (l : Label) : Option GlobalState :=
  match l with
  | .openWindow side duration => openPairingWindow s side duration
  | .requestPair side pid nonceI => requestPair s side pid nonceI
  | .opAccept side pid grants => acceptPair s side pid grants
  | .opReject side pid => rejectPair s side pid
  | .deliverStart idx nonceR => handleStart s idx nonceR
  | .deliver idx =>
    match listGet? s.net idx with
    | none => none
    | some env =>
      match env.msg with
      | .start _ _ _ => none -- starts are delivered via `deliverStart` (fresh nonce)
      | .response _ _ _ => handleResponse s idx
      | .reveal _ _ => handleReveal s idx
      | .revealAck _ _ => handleRevealAck s idx
      | .confirm _ _ => handleConfirm s idx
      | .confirmAck _ _ => handleConfirmAck s idx
      | .pairError _ _ => handlePairError s idx
      | .cancel _ _ => handleCancel s idx
      | .tReq _ _ => handleTransport s idx
      | .tProof _ _ => handleTransportProof s idx
      | .tCommit _ _ => handleTransportCommit s idx old
      | .tCommitAck _ _ => handleTransportCommitAck s idx old
  | .dup idx =>
    match listGet? s.net idx with
    | none => none
    | some env => some { s with net := s.net ++ [env] }
  | .confirmSend side pid => sendConfirm s side pid
  | .transportStart side pid => establishTransport s side pid
  | .loopRetry side pid => loopRetry s side pid
  | .loopExit side pid => loopExit s side pid
  | .sweep side pid => sweepExpiredPending s side pid
  | .tick dt => some { s with clock := s.clock + dt }

/-- Run a label sequence; `none` if any step is not enabled. Shared by the
proofs (theorems 4-5) and the executable scheduler. -/
def runList (old : Bool) (s : GlobalState) : List Label → Option GlobalState
  | [] => some s
  | l :: ls => match step? old s l with
    | none => none
    | some s' => runList old s' ls

/-- Reachability from the initial state under any interleaving. -/
inductive Reachable (old : Bool) (uuidI uuidR : String) : GlobalState → Prop where
  | refl : Reachable old uuidI uuidR (initialState uuidI uuidR)
  | step {s s' : GlobalState} {l : Label} :
      Reachable old uuidI uuidR s → step? old s l = some s' → Reachable old uuidI uuidR s'

/-- A successful `runList` extends any reachable state to a reachable one. -/
theorem reachable_runList_from {old : Bool} {uuidI uuidR : String} {s0 s : GlobalState} {ls : List Label}
    (h0 : Reachable old uuidI uuidR s0) (h : runList old s0 ls = some s) : Reachable old uuidI uuidR s := by
  induction ls generalizing s0 s with
  | nil =>
    simp [runList] at h
    subst s
    exact h0
  | cons l ls ih =>
    simp only [runList] at h
    cases hstep : step? old s0 l with
    | none => simp [hstep] at h
    | some s' =>
      simp [hstep] at h
      exact ih (.step h0 hstep) h

/-- A successful `runList` from the initial state witnesses reachability. -/
theorem reachable_runList {old : Bool} {uuidI uuidR : String} {s : GlobalState} {ls : List Label}
    (h : runList old (initialState uuidI uuidR) ls = some s) : Reachable old uuidI uuidR s :=
  reachable_runList_from .refl h

end Step
