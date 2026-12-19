import FedPair.Basic
import FedPair.Store
import FedPair.Service
import FedPair.Step
import FedPair.Theorems
import FedPair.Inv

/-!
## Theorem statements and proofs

`Reachable false` is the fixed implementation; `Reachable true` models the
pre-fix `activate` (theorem 5). Theorems 1-3 are conjuncts of the master
invariant `Inv` (proved in Inv.lean); theorems 4-5 are explicit reachable
witnesses; theorem 6 is the store-level tie-break lemma.
-/

namespace Proofs

open Store Service Step GlobalState

/-! ### Witness paths (validated against the model by `lake env lean`) -/

def g1 : Grants := { message := true, revive := false }
def g2 : Grants := { message := false, revive := true }

/-- The happy path: full handshake, both operators accept, both activate. -/
def happyPath : List Label := [
  .openWindow .R 600000,
  .requestPair .I "pid-1" "nI-1",
  .deliverStart 0 "nR-1",
  .deliver 0, -- response at I
  .deliver 0, -- reveal at R
  .deliver 0, -- revealAck at I
  .opAccept .I "pid-1" g1,
  .opAccept .R "pid-1" g2,
  .confirmSend .I "pid-1",
  .deliver 0, -- confirm at R
  .deliver 0, -- confirmAck at I
  .transportStart .I "pid-1",
  .deliver 0, -- tReq at R
  .deliver 0, -- tProof at I
  .deliver 0, -- tCommit at R
  .deliver 0, -- tCommitAck at I
]

/-- The pre-fix violation path: R's operator rejects after the transport
snapshot is taken but before the commit arrives; the OLD `activate` trusted
the snapshot and activates anyway. -/
def violationPath : List Label := [
  .openWindow .R 600000,
  .requestPair .I "pid-1" "nI-1",
  .deliverStart 0 "nR-1",
  .deliver 0, .deliver 0, .deliver 0,
  .opAccept .I "pid-1" g1,
  .opAccept .R "pid-1" g2,
  .confirmSend .I "pid-1",
  .deliver 0, .deliver 0,
  .transportStart .I "pid-1",
  .deliver 0, -- tReq at R: snapshot taken
  .deliver 0, -- tProof at I: tCommit sent
  .opReject .R "pid-1", -- R's operator rejects during the handshake
  .deliver 0, -- tCommit at R: OLD activate uses the snapshot
]

def t1 : Transcript :=
  { pairingId := "pid-1"
    initiatorNonce := "nI-1"
    responderNonce := "nR-1"
    initiator := "machine-I"
    responder := "machine-R" }

/-! ### Statements -/

/-- (T1) Mutual consent: if either machine holds an active peer created by
pairing `t`, then BOTH operators accepted `t` (so both machines held the same
transcript and showed the same code). -/
theorem mutual_consent {uuidI uuidR : String} {s : GlobalState}
    (h : Reachable false uuidI uuidR s) (side : Side) (a : Active)
    (ha : a ∈ (s.machine side).actives) :
    Answered s.I a.transcript ∧ Answered s.R a.transcript := by
  sorry

/-- (T2) Own access: the ACL a machine stores for the peer equals that machine's
own operator's latest answer for the pairing at activation, with presence
granted. -/
theorem own_access {uuidI uuidR : String} {s : GlobalState}
    (h : Reachable false uuidI uuidR s) (side : Side) (a : Active)
    (ha : a ∈ (s.machine side).actives) :
    ∃ g : Grants, lastAnswer (s.machine side) a.transcript = some g ∧ a.acl = aclOf g := by
  sorry

/-- (T3) No residue: once a machine's operator rejects pairing `t`, or `t`
expires there, that machine holds no live pending for `t` and no active peer
created by `t` — in this state and in every reachable state after it (the
invariant is proved for all reachable states and the logs only grow). -/
theorem no_residue {uuidI uuidR : String} {s : GlobalState}
    (h : Reachable false uuidI uuidR s) (side : Side) (t : Transcript)
    (hlog : t ∈ (s.machine side).rejectLog ∨ t ∈ (s.machine side).expireLog ∨
      ∃ p ∈ (s.machine side).pendings, p.transcript = t ∧ isExpired p s.clock) :
    (∀ p ∈ (s.machine side).pendings, p.transcript = t → isExpired p s.clock) ∧
    (∀ a ∈ (s.machine side).actives, a.transcript ≠ t) := by
  sorry

/-- (T4) Non-vacuity: a reachable state exists in which both machines are
active for the same pairing. The witness uses the concrete machine uuids
"machine-I"/"machine-R"; the path is the full handshake with both operators
accepting. -/
theorem non_vacuity :
    ∃ s : GlobalState, Reachable false "machine-I" "machine-R" s ∧ ∃ t : Transcript,
      (∃ a ∈ s.I.actives, a.transcript = t) ∧ (∃ a ∈ s.R.actives, a.transcript = t) := by
  let sFinal : GlobalState :=
    (runList false (initialState "machine-I" "machine-R") happyPath).getD (initialState "machine-I" "machine-R")
  have hrun : runList false (initialState "machine-I" "machine-R") happyPath = some sFinal := by
    decide
  have hreach : Reachable false "machine-I" "machine-R" sFinal := reachable_runList hrun
  have hI : ∃ a ∈ sFinal.I.actives, a.transcript = t1 := by decide
  have hR : ∃ a ∈ sFinal.R.actives, a.transcript = t1 := by decide
  exact ⟨sFinal, hreach, t1, hI, hR⟩

/-- (T5) Pre-fix violation: under the OLD `activate` (which trusted the
caller's copy of the pending), a reject during the transport handshake still
activates — the reachable state below has the pairing in the machine's
rejectLog AND an active peer created by it, violating (T3). The same path
under the fixed model (`old = false`) refuses activation. -/
theorem pre_fix_violation :
    ∃ s : GlobalState, Reachable true "machine-I" "machine-R" s ∧ ∃ (side : Side) (t : Transcript),
      t ∈ (s.machine side).rejectLog ∧ ∃ a ∈ (s.machine side).actives, a.transcript = t := by
  let sFinal : GlobalState :=
    (runList true (initialState "machine-I" "machine-R") violationPath).getD (initialState "machine-I" "machine-R")
  have hrun : runList true (initialState "machine-I" "machine-R") violationPath = some sFinal := by
    decide
  have hreach : Reachable true "machine-I" "machine-R" sFinal := reachable_runList hrun
  have hrej : t1 ∈ sFinal.R.rejectLog := by decide
  have hact : ∃ a ∈ sFinal.R.actives, a.transcript = t1 := by decide
  exact ⟨sFinal, hreach, .R, t1, hrej, hact⟩

/-- The fixed model refuses the same path: the reject lands and no active
peer is created (the store re-reads the stored pending, which is gone). -/
theorem fixed_refuses_violation_path :
    let sFinal : GlobalState :=
      (runList false (initialState "machine-I" "machine-R") violationPath).getD (initialState "machine-I" "machine-R")
    t1 ∈ sFinal.R.rejectLog ∧ ¬ ∃ a ∈ sFinal.R.actives, a.transcript = t1 := by
  decide

/-- String `<` is trichotomous (via the ByteArray order core provides). -/
theorem string_lt_trichotomy (a b : String) : a < b ∨ a = b ∨ b < a := by
  change a.toByteArray < b.toByteArray ∨ a = b ∨ b.toByteArray < a.toByteArray
  rcases Std.Trichotomous.rel_or_eq_or_rel_swap
    (r := (· < · : ByteArray → ByteArray → Prop)) (a := a.toByteArray) (b := b.toByteArray) with (h | h | h)
  · exact Or.inl h
  · exact Or.inr (Or.inl (String.toByteArray_inj.mp h))
  · exact Or.inr (Or.inr h)

/-- String `<` is asymmetric. -/
theorem string_lt_asymm {a b : String} (hab : a < b) : ¬ b < a := by
  change a.toByteArray < b.toByteArray at hab
  change ¬ b.toByteArray < a.toByteArray
  intro hba
  exact Std.Asymm.asymm (r := (· < · : ByteArray → ByteArray → Prop)) _ _ hab hba

/-- The both-initiated tie-break (store.ts:139-145 `preferredPending`): for two
pairings with different initiators, the rule is order-independent — both
machines apply it to the same two transcripts and keep the same pairing
(the initiator whose machine UUID sorts first wins, regardless of arrival
order). -/
theorem preferredPending_comm (x y : Pending) (h : x.transcript.initiator ≠ y.transcript.initiator) :
    preferredPending x y = preferredPending y x := by
  unfold preferredPending
  have hxy : (x.transcript.initiator == y.transcript.initiator) = false :=
    Bool.eq_false_iff.mpr (mt beq_iff_eq.mp h)
  have hyx : (y.transcript.initiator == x.transcript.initiator) = false :=
    Bool.eq_false_iff.mpr (mt beq_iff_eq.mp (Ne.symm h))
  simp [hxy, hyx]
  rcases string_lt_trichotomy x.transcript.initiator y.transcript.initiator with (hlt | heq | hgt)
  · have hnyx : ¬ y.transcript.initiator < x.transcript.initiator := string_lt_asymm hlt
    simp [hlt, hnyx]
  · exact (h heq).elim
  · have hnxy : ¬ x.transcript.initiator < y.transcript.initiator := string_lt_asymm hgt
    simp [hgt, hnxy]

end Proofs
