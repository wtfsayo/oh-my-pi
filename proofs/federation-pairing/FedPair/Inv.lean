import FedPair.Basic
import FedPair.Store
import FedPair.Service
import FedPair.Step
import FedPair.Theorems

/-!
## Invariant proof

`Inv s` is preserved by every step of the fixed model (`inv_step`) and holds
of the initial state (`inv_init`), hence of every reachable state
(`inv_reachable`). The theorems in Theorems.lean are conjuncts of `Inv`.
-/

namespace Proofs

open Store Service Step GlobalState

/-! ### List helpers -/

theorem find?_spec {α : Type} {l : List α} {p : α → Bool} {x : α} (h : l.find? p = some x) :
    x ∈ l ∧ p x = true := by
  induction l with
  | nil => simp at h
  | cons a l ih =>
    rw [List.find?_cons] at h
    by_cases hpa : p a = true
    · rw [hpa] at h
      simp at h
      subst x
      exact ⟨by simp, hpa⟩
    · have hpa' : p a = false := by simpa using hpa
      rw [hpa'] at h
      simp at h
      rcases ih h with ⟨hm, hp⟩
      exact ⟨by simp [hm], hp⟩

theorem find?_none_spec {α : Type} {l : List α} {p : α → Bool} (h : l.find? p = none) :
    ∀ x ∈ l, p x = false := by
  induction l with
  | nil => simp
  | cons a l ih =>
    rw [List.find?_cons] at h
    by_cases hpa : p a = true
    · rw [hpa] at h
      simp at h
    · have hpa' : p a = false := by simpa using hpa
      rw [hpa'] at h
      intro x hx
      rcases List.mem_cons.mp hx with (rfl | hx')
      · exact hpa'
      · exact ih h x hx'

theorem mem_map_ite {α : Type} {l : List α} {c : α → Bool} {g : α → α} {x : α}
    (h : x ∈ l.map (fun a => if c a then g a else a)) :
    x ∈ l ∨ ∃ a ∈ l, c a = true ∧ g a = x := by
  induction l with
  | nil => simp at h
  | cons a l ih =>
    simp only [List.map, List.mem_cons] at h
    rcases h with (rfl | h)
    · by_cases hc : c a = true
      · exact Or.inr ⟨a, by simp, hc, by simp [hc]⟩
      · exact Or.inl (by simp [hc])
    · rcases ih h with (h' | ⟨a', ha', hc', hg'⟩)
      · exact Or.inl (by simp [h'])
      · exact Or.inr ⟨a', by simp [ha'], hc', hg'⟩

theorem pairwise_map_key {α β : Type} {l : List α} {f : α → α} {key : α → β} [DecidableEq β]
    (hkey : ∀ a, key (f a) = key a) :
    List.Pairwise (fun a b : α => key a ≠ key b) (l.map f) ↔
      List.Pairwise (fun a b : α => key a ≠ key b) l := by
  rw [List.pairwise_map]
  simp only [hkey]

/-! ### Machine/state helpers -/

theorem updateMachine_self (s : GlobalState) (side : Side) (m : MachineState) :
    (s.updateMachine side m).machine side = m := by
  cases side <;> rfl

theorem updateMachine_peer (s : GlobalState) (side : Side) (m : MachineState) :
    (s.updateMachine side m).machine side.peer = s.machine side.peer := by
  cases side <;> rfl

theorem machineOf_uuid (s : GlobalState) (side : Side) (hne : s.I.uuid ≠ s.R.uuid) :
    machineOf s (s.uuidOf side) = s.machine side := by
  cases side <;>
    simp [machineOf, GlobalState.uuidOf, GlobalState.machine, hne, Ne.symm hne]

theorem Answered.mono {m m' : MachineState} (h : m.answerLog ⊆ m'.answerLog) {t : Transcript}
    (ha : Answered m t) : Answered m' t := by
  rcases ha with ⟨g, hg⟩
  exact ⟨g, h hg⟩

theorem answered_of_lastAnswer {m : MachineState} {t : Transcript} {g : Grants}
    (h : lastAnswer m t = some g) : Answered m t := by
  unfold lastAnswer at h
  match hdis : m.answerLog.find? (fun e => e.1 == t) with
  | none => simp [hdis] at h
  | some e =>
    simp [hdis] at h
    have hmem := find?_spec hdis
    have het : e.1 = t := by simpa using hmem.2
    refine ⟨g, ?_⟩
    have he : e = (t, g) := by
      apply Prod.ext
      · exact het
      · exact h
    rw [he] at hmem
    exact hmem.1

/-! ### Step helpers -/

theorem mem_of_listGet? {α : Type} {l : List α} {idx : Nat} {x : α} (h : listGet? l idx = some x) :
    x ∈ l := by
  induction l generalizing idx with
  | nil => simp [listGet?] at h
  | cons a l ih =>
    cases idx with
    | zero =>
      simp [listGet?] at h
      subst x
      simp
    | succ i =>
      simp [listGet?] at h
      exact List.mem_cons_of_mem a (ih h)

theorem listRemoveIdx_subset {α : Type} (l : List α) (idx : Nat) : listRemoveIdx l idx ⊆ l := by
  induction l generalizing idx with
  | nil => intro x hx; simp [listRemoveIdx] at hx
  | cons a l ih =>
    cases idx with
    | zero =>
      intro x hx
      simp [listRemoveIdx] at hx
      exact List.mem_cons_of_mem a hx
    | succ i =>
      intro x hx
      simp [listRemoveIdx] at hx
      rcases hx with (rfl | hx')
      · simp
      · exact List.mem_cons_of_mem a (ih i hx')

theorem send_net (s : GlobalState) (src dst : String) (msg : Msg) :
    (send s src dst msg).net = s.net ++ [{ src := src, dst := dst, msg := msg }] := by
  rfl

theorem send_net_subset (s : GlobalState) (src dst : String) (msg : Msg) :
    s.net ⊆ (send s src dst msg).net := by
  intro x hx
  rw [send_net]
  exact List.mem_append_left _ hx

theorem consume_net (s : GlobalState) (idx : Nat) : (consume s idx).net = listRemoveIdx s.net idx := by
  rfl

theorem consume_net_subset (s : GlobalState) (idx : Nat) : (consume s idx).net ⊆ s.net := by
  rw [consume_net]
  exact listRemoveIdx_subset s.net idx

theorem machineOf_of_mem_uuid {s : GlobalState} {u : String} (hne : s.I.uuid ≠ s.R.uuid)
    (h : u = s.I.uuid ∨ u = s.R.uuid) :
    (u = s.I.uuid ∧ machineOf s u = s.I) ∨ (u = s.R.uuid ∧ machineOf s u = s.R) := by
  rcases h with (rfl | rfl)
  · left; exact ⟨rfl, by simp [machineOf]⟩
  · right; exact ⟨rfl, by simp [machineOf, Ne.symm hne]⟩

theorem pairwise_nil {α : Type} {R : α → α → Prop} : List.Pairwise R [] :=
  List.Pairwise.nil

/-! ### Generic preservation helpers -/

/-- Lift a per-side property through `updateMachine`: the updated side gets `m`,
the peer side is untouched. -/
theorem forall_side_upd {s : GlobalState} {side : Side} {m : MachineState} {P : Side → MachineState → Prop}
    (hself : P side m) (hpeer : P side.peer (GlobalState.machine s side.peer)) :
    ∀ sd, P sd (GlobalState.machine (s.updateMachine side m) sd) := by
  intro sd
  cases sd with
  | I =>
    cases side with
    | I => exact hself
    | R => exact hpeer
  | R =>
    cases side with
    | I => exact hpeer
    | R => exact hself

theorem upd_uuid (s : GlobalState) (side : Side) (m : MachineState) (sd : Side)
    (hu : m.uuid = (GlobalState.machine s side).uuid) :
    GlobalState.uuidOf (s.updateMachine side m) sd = GlobalState.uuidOf s sd := by
  cases sd <;> cases side <;>
    simp [GlobalState.updateMachine, GlobalState.uuidOf, GlobalState.machine, hu]

theorem upd_net (s : GlobalState) (side : Side) (m : MachineState) :
    (s.updateMachine side m).net = s.net := by
  cases side <;> rfl

theorem upd_clock (s : GlobalState) (side : Side) (m : MachineState) :
    (s.updateMachine side m).clock = s.clock := by
  cases side <;> rfl

theorem isExpired_mono {p : Pending} {c c' : Nat} (hcc' : c ≤ c') (he : isExpired p c) : isExpired p c' := by
  unfold isExpired at he ⊢
  simp only [decide_eq_true_eq] at he ⊢
  exact Nat.le_trans he hcc'

theorem answered_both_mono {s s' : GlobalState} (hI : s.I.answerLog ⊆ s'.I.answerLog)
    (hR : s.R.answerLog ⊆ s'.R.answerLog) {t : Transcript}
    (h : Answered s.I t ∧ Answered s.R t) : Answered s'.I t ∧ Answered s'.R t :=
  ⟨Answered.mono hI h.1, Answered.mono hR h.2⟩

/-- `send` keeps every net-quantified property for old envelopes and adds one new one. -/
theorem net_forall_send {s : GlobalState} {src dst : String} {msg : Msg} {P : Envelope → Prop}
    (hold : ∀ env ∈ s.net, P env) (hnew : P { src := src, dst := dst, msg := msg }) :
    ∀ env ∈ (send s src dst msg).net, P env := by
  intro env henv
  rw [send_net] at henv
  rcases List.mem_append.mp henv with (h | h)
  · exact hold env h
  · simp at h
    subst env
    exact hnew

/-- `consume` keeps every net-quantified property (the net only shrinks). -/
theorem net_forall_consume {s : GlobalState} {idx : Nat} {P : Envelope → Prop}
    (hold : ∀ env ∈ s.net, P env) : ∀ env ∈ (consume s idx).net, P env := by
  intro env henv
  exact hold env (consume_net_subset s idx henv)

theorem answerLog_subset_refl (m : MachineState) : m.answerLog ⊆ m.answerLog := fun _ h => h

/-- `Answered` through `machineOf` is preserved when a machine's answerLog only grows
and its uuid is unchanged. -/
theorem answered_machineOf_upd {s : GlobalState} {side : Side} {m : MachineState} {u : String} {t : Transcript}
    (hu : m.uuid = (GlobalState.machine s side).uuid)
    (hlog : (GlobalState.machine s side).answerLog ⊆ m.answerLog) :
    Answered (machineOf s u) t → Answered (machineOf (s.updateMachine side m) u) t := by
  cases side with
  | I =>
    by_cases h : u = s.I.uuid
    · simp [machineOf, GlobalState.updateMachine, GlobalState.machine, hu, h]
      intro ha
      exact Answered.mono hlog ha
    · simp [machineOf, GlobalState.updateMachine, GlobalState.machine, hu, h]
  | R =>
    by_cases h : u = s.I.uuid
    · simp [machineOf, GlobalState.updateMachine, GlobalState.machine, hu, h]
    · simp [machineOf, GlobalState.updateMachine, GlobalState.machine, hu, h]
      intro ha
      exact Answered.mono hlog ha

/-! ### Generic preservation lemmas

`NetFields s` bundles the six net-quantified Inv fields. The master lemma
`inv_upd_master` preserves Inv when the machine update preserves every
Inv-relevant machine component (`MachPreserved`) and the net fields are
supplied; three small lemmas produce `NetFields` for the three net shapes the
labels use: unchanged, append one envelope, remove one and append one.
-/


theorem upd_I_uuid {s : GlobalState} {side : Side} {m : MachineState}
    (hu : m.uuid = (GlobalState.machine s side).uuid) :
    (s.updateMachine side m).I.uuid = s.I.uuid := by
  cases side with
  | I => simp [GlobalState.updateMachine, GlobalState.machine, hu]
  | R => rfl

theorem upd_R_uuid {s : GlobalState} {side : Side} {m : MachineState}
    (hu : m.uuid = (GlobalState.machine s side).uuid) :
    (s.updateMachine side m).R.uuid = s.R.uuid := by
  cases side with
  | I => rfl
  | R => simp [GlobalState.updateMachine, GlobalState.machine, hu]

theorem upd_uuidOf {s : GlobalState} {side : Side} {m : MachineState} (sd : Side)
    (hu : m.uuid = (GlobalState.machine s side).uuid) :
    GlobalState.uuidOf (s.updateMachine side m) sd = GlobalState.uuidOf s sd := by
  cases sd <;> cases side <;>
    simp [GlobalState.updateMachine, GlobalState.uuidOf, GlobalState.machine, hu]

theorem upd_uuidNe {s : GlobalState} {side : Side} {m : MachineState}
    (hu : m.uuid = (GlobalState.machine s side).uuid) (hne : s.I.uuid ≠ s.R.uuid) :
    (s.updateMachine side m).I.uuid ≠ (s.updateMachine side m).R.uuid := by
  rw [upd_I_uuid hu, upd_R_uuid hu]
  exact hne

theorem answered_upd_I {s : GlobalState} {side : Side} {m : MachineState} {t : Transcript}
    (hu : m.uuid = (GlobalState.machine s side).uuid)
    (hlog : (GlobalState.machine s side).answerLog ⊆ m.answerLog) :
    Answered s.I t → Answered (s.updateMachine side m).I t := by
  cases side with
  | I =>
    simp [GlobalState.updateMachine, GlobalState.machine]
    intro h
    exact Answered.mono hlog h
  | R => exact id

theorem answered_upd_R {s : GlobalState} {side : Side} {m : MachineState} {t : Transcript}
    (hu : m.uuid = (GlobalState.machine s side).uuid)
    (hlog : (GlobalState.machine s side).answerLog ⊆ m.answerLog) :
    Answered s.R t → Answered (s.updateMachine side m).R t := by
  cases side with
  | I => exact id
  | R =>
    simp [GlobalState.updateMachine, GlobalState.machine]
    intro h
    exact Answered.mono hlog h

/-- The six net-quantified Inv fields, bundled. -/
structure NetFields (s : GlobalState) : Prop where
  netUuids : ∀ env ∈ s.net, (env.src = s.I.uuid ∨ env.src = s.R.uuid) ∧
    (env.dst = s.I.uuid ∨ env.dst = s.R.uuid) ∧ env.src ≠ env.dst
  msgConsistent : ∀ env ∈ s.net, MsgConsistent env
  tReqDst : ∀ env ∈ s.net, ∀ pid t, env.msg = .tReq pid t → env.dst = t.responder
  tCommitDst : ∀ env ∈ s.net, ∀ pid t, env.msg = .tCommit pid t → env.dst = t.responder
  netConfirmAnswered : ∀ env ∈ s.net, ∀ pid t, env.msg = .confirm pid t → Answered (machineOf s env.src) t
  netCommitAckAnswered : ∀ env ∈ s.net, ∀ pid t, env.msg = .tCommitAck pid t → Answered (machineOf s env.src) t

theorem netFields_of_inv {s : GlobalState} (hi : Inv s) : NetFields s :=
  ⟨hi.netUuids, hi.msgConsistent, hi.tReqDst, hi.tCommitDst, hi.netConfirmAnswered, hi.netCommitAckAnswered⟩

theorem answered_machineOf_eq {s s' : GlobalState} {u : String} {t : Transcript}
    (hIuuid : s'.I.uuid = s.I.uuid) (hRuuid : s'.R.uuid = s.R.uuid)
    (hIlog : s'.I.answerLog = s.I.answerLog) (hRlog : s'.R.answerLog = s.R.answerLog) :
    Answered (machineOf s' u) t = Answered (machineOf s u) t := by
  unfold machineOf Answered
  by_cases h : u = s'.I.uuid
  · have h' : u = s.I.uuid := by rwa [hIuuid] at h
    simp [h, h', hIuuid, hRuuid, hIlog, hRlog]
  · have h' : ¬ u = s.I.uuid := by rwa [← hIuuid]
    simp [h, h', hIuuid, hRuuid, hIlog, hRlog]

/-- Machine projections of a state whose only change is the net. -/
theorem netOnly_machine {s : GlobalState} {NET : List Envelope} (sd : Side) :
    GlobalState.machine ({ s with net := NET }) sd = GlobalState.machine s sd := by
  cases sd <;> rfl

theorem netOnly_I_uuid {s : GlobalState} {NET : List Envelope} : ({ s with net := NET }).I.uuid = s.I.uuid := rfl
theorem netOnly_R_uuid {s : GlobalState} {NET : List Envelope} : ({ s with net := NET }).R.uuid = s.R.uuid := rfl
theorem netOnly_I_answerLog {s : GlobalState} {NET : List Envelope} :
    ({ s with net := NET }).I.answerLog = s.I.answerLog := rfl
theorem netOnly_R_answerLog {s : GlobalState} {NET : List Envelope} :
    ({ s with net := NET }).R.answerLog = s.R.answerLog := rfl
theorem netOnly_clock {s : GlobalState} {NET : List Envelope} : ({ s with net := NET }).clock = s.clock := rfl

theorem updSelf_machine {s : GlobalState} {side : Side} {m : MachineState} {NET : List Envelope} :
    GlobalState.machine ({ s.updateMachine side m with net := NET }) side = m := by
  cases side <;> rfl

theorem updPeer_machine {s : GlobalState} {side : Side} {m : MachineState} {NET : List Envelope} :
    GlobalState.machine ({ s.updateMachine side m with net := NET }) side.peer = GlobalState.machine s side.peer := by
  cases side <;> rfl

theorem updPeerPeer_machine {s : GlobalState} {side : Side} {m : MachineState} {NET : List Envelope} :
    GlobalState.machine ({ s.updateMachine side m with net := NET }) side.peer.peer = m := by
  cases side <;> rfl

theorem roleUuid_state_eq {s s' : GlobalState} (huuid : ∀ sd, GlobalState.uuidOf s' sd = GlobalState.uuidOf s sd)
    (sd : Side) (p : Pending) : RoleUuid s' sd p ↔ RoleUuid s sd p := by
  unfold RoleUuid
  rw [huuid sd, huuid sd.peer]


theorem peer_peer (sd : Side) : sd.peer.peer = sd := by
  cases sd <;> rfl

/-- `forall_side_upd` for a target state `s'` whose machine function is the updated one. -/
theorem forall_side_upd_state {s s' : GlobalState} {side : Side} {m' : MachineState}
    (hmach : ∀ sd, GlobalState.machine s' sd = GlobalState.machine (s.updateMachine side m') sd)
    {P : Side → MachineState → Prop} (hself : P side m') (hpeer : P side.peer (GlobalState.machine s side.peer)) :
    ∀ sd, P sd (GlobalState.machine s' sd) := by
  intro sd
  rw [hmach sd]
  exact forall_side_upd hself hpeer sd

/-- The machine-proj preservation hypotheses, bundled. -/
structure MachPreserved (s : GlobalState) (side : Side) (m' : MachineState) : Prop where
  uuid : m'.uuid = (GlobalState.machine s side).uuid
  pendings : m'.pendings = (GlobalState.machine s side).pendings
  actives : m'.actives = (GlobalState.machine s side).actives
  answerLog : m'.answerLog = (GlobalState.machine s side).answerLog
  rejectLog : m'.rejectLog = (GlobalState.machine s side).rejectLog
  expireLog : m'.expireLog = (GlobalState.machine s side).expireLog
  pairingIndex : m'.pairingIndex = (GlobalState.machine s side).pairingIndex
  transportSnap : m'.transportSnap = (GlobalState.machine s side).transportSnap

/-- The net-envelope properties, with respect to the state `s`. -/
structure EnvOK (s : GlobalState) (env : Envelope) : Prop where
  srcUuid : env.src = s.I.uuid ∨ env.src = s.R.uuid
  dstUuid : env.dst = s.I.uuid ∨ env.dst = s.R.uuid
  ne : env.src ≠ env.dst
  msgConsistent : MsgConsistent env
  tReqDst : ∀ pid t, env.msg = .tReq pid t → env.dst = t.responder
  tCommitDst : ∀ pid t, env.msg = .tCommit pid t → env.dst = t.responder
  confirmAnswered : ∀ pid t, env.msg = .confirm pid t → Answered (machineOf s env.src) t
  commitAckAnswered : ∀ pid t, env.msg = .tCommitAck pid t → Answered (machineOf s env.src) t

theorem netFields_same {s s' : GlobalState}
    (hIuuid : s'.I.uuid = s.I.uuid) (hRuuid : s'.R.uuid = s.R.uuid)
    (hIlog : s'.I.answerLog = s.I.answerLog) (hRlog : s'.R.answerLog = s.R.answerLog)
    (hnet : s'.net = s.net) (hn : NetFields s) : NetFields s' := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [hnet, hIuuid, hRuuid]; exact hn.netUuids
  · rw [hnet]; exact hn.msgConsistent
  · rw [hnet]; exact hn.tReqDst
  · rw [hnet]; exact hn.tCommitDst
  · intro env henv pid t ht
    rw [hnet] at henv
    rw [answered_machineOf_eq hIuuid hRuuid hIlog hRlog]
    exact hn.netConfirmAnswered env henv pid t ht
  · intro env henv pid t ht
    rw [hnet] at henv
    rw [answered_machineOf_eq hIuuid hRuuid hIlog hRlog]
    exact hn.netCommitAckAnswered env henv pid t ht

theorem netFields_append {s s' : GlobalState} {env : Envelope}
    (hIuuid : s'.I.uuid = s.I.uuid) (hRuuid : s'.R.uuid = s.R.uuid)
    (hIlog : s'.I.answerLog = s.I.answerLog) (hRlog : s'.R.answerLog = s.R.answerLog)
    (hnet : s'.net = s.net ++ [env]) (he : EnvOK s env) (hn : NetFields s) : NetFields s' := by
  have hmem : ∀ env' ∈ s'.net, env' ∈ s.net ∨ env' = env := by
    intro env' henv'
    rw [hnet] at henv'
    rcases List.mem_append.mp henv' with (h | h)
    · exact Or.inl h
    · simp at h; exact Or.inr h
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro env' henv'
    rcases hmem env' henv' with (h | rfl)
    · rw [hIuuid, hRuuid]; exact hn.netUuids env' h
    · rw [hIuuid, hRuuid]; exact ⟨he.srcUuid, he.dstUuid, he.ne⟩
  · intro env' henv'
    rcases hmem env' henv' with (h | rfl)
    · exact hn.msgConsistent env' h
    · exact he.msgConsistent
  · intro env' henv' pid t ht
    rcases hmem env' henv' with (h | rfl)
    · exact hn.tReqDst env' h pid t ht
    · exact he.tReqDst pid t ht
  · intro env' henv' pid t ht
    rcases hmem env' henv' with (h | rfl)
    · exact hn.tCommitDst env' h pid t ht
    · exact he.tCommitDst pid t ht
  · intro env' henv' pid t ht
    rw [answered_machineOf_eq hIuuid hRuuid hIlog hRlog]
    rcases hmem env' henv' with (h | rfl)
    · exact hn.netConfirmAnswered env' h pid t ht
    · exact he.confirmAnswered pid t ht
  · intro env' henv' pid t ht
    rw [answered_machineOf_eq hIuuid hRuuid hIlog hRlog]
    rcases hmem env' henv' with (h | rfl)
    · exact hn.netCommitAckAnswered env' h pid t ht
    · exact he.commitAckAnswered pid t ht

theorem netFields_removeAppend {s s' : GlobalState} {idx : Nat} {env : Envelope}
    (hIuuid : s'.I.uuid = s.I.uuid) (hRuuid : s'.R.uuid = s.R.uuid)
    (hIlog : s'.I.answerLog = s.I.answerLog) (hRlog : s'.R.answerLog = s.R.answerLog)
    (hnet : s'.net = listRemoveIdx s.net idx ++ [env]) (he : EnvOK s env) (hn : NetFields s) : NetFields s' := by
  have hmem : ∀ env' ∈ s'.net, env' ∈ s.net ∨ env' = env := by
    intro env' henv'
    rw [hnet] at henv'
    rcases List.mem_append.mp henv' with (h | h)
    · exact Or.inl (listRemoveIdx_subset s.net idx h)
    · simp at h; exact Or.inr h
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro env' henv'
    rcases hmem env' henv' with (h | rfl)
    · rw [hIuuid, hRuuid]; exact hn.netUuids env' h
    · rw [hIuuid, hRuuid]; exact ⟨he.srcUuid, he.dstUuid, he.ne⟩
  · intro env' henv'
    rcases hmem env' henv' with (h | rfl)
    · exact hn.msgConsistent env' h
    · exact he.msgConsistent
  · intro env' henv' pid t ht
    rcases hmem env' henv' with (h | rfl)
    · exact hn.tReqDst env' h pid t ht
    · exact he.tReqDst pid t ht
  · intro env' henv' pid t ht
    rcases hmem env' henv' with (h | rfl)
    · exact hn.tCommitDst env' h pid t ht
    · exact he.tCommitDst pid t ht
  · intro env' henv' pid t ht
    rw [answered_machineOf_eq hIuuid hRuuid hIlog hRlog]
    rcases hmem env' henv' with (h | rfl)
    · exact hn.netConfirmAnswered env' h pid t ht
    · exact he.confirmAnswered pid t ht
  · intro env' henv' pid t ht
    rw [answered_machineOf_eq hIuuid hRuuid hIlog hRlog]
    rcases hmem env' henv' with (h | rfl)
    · exact hn.netCommitAckAnswered env' h pid t ht
    · exact he.commitAckAnswered pid t ht

/-- Master lemma: Inv is preserved when the machine update preserves every
Inv-relevant machine component and the net fields hold for the new state. -/
theorem inv_upd_master {s s' : GlobalState} {side : Side} {m' : MachineState} {NET : List Envelope}
    {UP UN : List String}
    (hs' : s' = { s.updateMachine side m' with net := NET, usedPids := UP, usedNonces := UN })
    (hp : MachPreserved s side m') (hn : NetFields s') (hi : Inv s) : Inv s' := by
  have hmach : ∀ sd, GlobalState.machine s' sd = GlobalState.machine (s.updateMachine side m') sd := by
    intro sd; rw [hs']; cases side <;> cases sd <;> rfl
  have hIuuid : s'.I.uuid = s.I.uuid := by
    rw [hs']; cases side with
    | I => simp [GlobalState.updateMachine, GlobalState.machine, hp.uuid]
    | R => rfl
  have hRuuid : s'.R.uuid = s.R.uuid := by
    rw [hs']; cases side with
    | I => rfl
    | R => simp [GlobalState.updateMachine, GlobalState.machine, hp.uuid]
  have hIlog : s'.I.answerLog = s.I.answerLog := by
    rw [hs']
    cases side with
    | I => simp [GlobalState.updateMachine, GlobalState.machine, hp.answerLog]
    | R => rfl
  have hRlog : s'.R.answerLog = s.R.answerLog := by
    rw [hs']
    cases side with
    | I => rfl
    | R => simp [GlobalState.updateMachine, GlobalState.machine, hp.answerLog]
  have huuid : ∀ sd, GlobalState.uuidOf s' sd = GlobalState.uuidOf s sd := by
    intro sd; rw [hs']; exact upd_uuidOf sd hp.uuid
  have hmachSelf : GlobalState.machine s' side = m' := by rw [hs']; cases side <;> rfl
  have hmachPeer : GlobalState.machine s' side.peer = GlobalState.machine s side.peer := by
    rw [hs']; cases side <;> rfl
  have hmachPeerPeer : GlobalState.machine s' side.peer.peer = m' := by
    rw [hs']; cases side <;> rfl
  have hansSubset : (GlobalState.machine s side).answerLog ⊆ m'.answerLog := by
    rw [hp.answerLog]; exact fun _ h => h
  have hclock : s'.clock = s.clock := by rw [hs']; cases side <;> rfl
  refine ⟨?_, hn.netUuids, hn.msgConsistent, hn.tReqDst, hn.tCommitDst, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_,
    hn.netConfirmAnswered, hn.netCommitAckAnswered, ?_, ?_, ?_, ?_⟩
  · -- uuidNe
    rw [hIuuid, hRuuid]; exact hi.uuidNe
  · -- pendPidDistinct
    refine forall_side_upd_state hmach (P := fun _ m =>
      List.Pairwise (fun a b : Pending => a.transcript.pairingId ≠ b.transcript.pairingId) m.pendings) ?_ ?_
    · rw [hp.pendings]; exact hi.pendPidDistinct side
    · exact hi.pendPidDistinct side.peer
  · -- activePeerDistinct
    refine forall_side_upd_state hmach (P := fun _ m =>
      List.Pairwise (fun a b : Active => a.peerUuid ≠ b.peerUuid) m.actives) ?_ ?_
    · rw [hp.actives]; exact hi.activePeerDistinct side
    · exact hi.activePeerDistinct side.peer
  · -- activeNoPending
    refine forall_side_upd_state hmach (P := fun _ m =>
      ∀ a ∈ m.actives, ∀ p ∈ m.pendings, a.transcript ≠ p.transcript) ?_ ?_
    · intro a ha p hp2
      rw [hp.actives] at ha; rw [hp.pendings] at hp2
      exact hi.activeNoPending side a ha p hp2
    · exact hi.activeNoPending side.peer
  · -- pendingInIndex
    refine forall_side_upd_state hmach (P := fun _ m =>
      ∀ p ∈ m.pendings, ∃ pid, (pid, p.transcript) ∈ m.pairingIndex) ?_ ?_
    · intro p hp2
      rw [hp.pendings] at hp2; rw [hp.pairingIndex]
      exact hi.pendingInIndex side p hp2
    · intro p hp2; exact hi.pendingInIndex side.peer p hp2
  · -- activeInIndex
    refine forall_side_upd_state hmach (P := fun _ m =>
      ∀ a ∈ m.actives, ∃ pid, (pid, a.transcript) ∈ m.pairingIndex) ?_ ?_
    · intro a ha
      rw [hp.actives] at ha; rw [hp.pairingIndex]
      exact hi.activeInIndex side a ha
    · intro a ha; exact hi.activeInIndex side.peer a ha
  · -- logInIndex
    refine forall_side_upd_state hmach (P := fun _ m =>
      (∀ t ∈ m.rejectLog, ∃ pid, (pid, t) ∈ m.pairingIndex) ∧
      (∀ t ∈ m.expireLog, ∃ pid, (pid, t) ∈ m.pairingIndex)) ?_ ?_
    · rw [hp.rejectLog, hp.expireLog]; rw [hp.pairingIndex]; exact hi.logInIndex side
    · exact hi.logInIndex side.peer
  · -- roleUuid
    simp only [roleUuid_state_eq huuid]
    refine forall_side_upd_state hmach (P := fun sd m => ∀ p ∈ m.pendings, RoleUuid s sd p) ?_ ?_
    · intro p hp2; rw [hp.pendings] at hp2; exact hi.roleUuid side p hp2
    · exact hi.roleUuid side.peer
  · -- acceptedLatest
    refine forall_side_upd_state hmach (P := fun _ m =>
      ∀ p ∈ m.pendings, ∀ g : Grants, p.accepted = some g → lastAnswer m p.transcript = some g) ?_ ?_
    · intro p hp2 g hacc
      rw [hp.pendings] at hp2
      simpa [lastAnswer, hp.answerLog] using hi.acceptedLatest side p hp2 g hacc
    · intro p hp2 g hacc; exact hi.acceptedLatest side.peer p hp2 g hacc
  · -- respConfirmAnswered
    refine forall_side_upd_state hmach (P := fun sd m =>
      ∀ p ∈ m.pendings, p.role = .responder → p.remoteConfirmReceived →
        Answered (GlobalState.machine s' sd.peer) p.transcript) ?_ ?_
    · intro p hp2 hrole hrcr
      rw [hp.pendings] at hp2
      rw [hmachPeer]
      exact hi.respConfirmAnswered side p hp2 hrole hrcr
    · intro p hp2 hrole hrcr
      rw [hmachPeerPeer]
      simpa [Answered, hp.answerLog, peer_peer] using hi.respConfirmAnswered side.peer p hp2 hrole hrcr
  · -- snapFacts
    refine forall_side_upd_state hmach (P := fun sd m => ∀ t copy, m.transportSnap = some (t, copy) →
      copy.transcript = t ∧
      (copy.role = .responder → copy.remoteConfirmReceived ∧
        Answered (GlobalState.machine s' sd) t ∧ Answered (GlobalState.machine s' sd.peer) t ∧
        t.responder = GlobalState.uuidOf s' sd ∧ t.initiator = GlobalState.uuidOf s' sd.peer) ∧
      (copy.role = .initiator → t.initiator = GlobalState.uuidOf s' sd ∧ t.responder = GlobalState.uuidOf s' sd.peer)) ?_ ?_
    · intro t copy hsnap
      rw [hp.transportSnap] at hsnap
      rcases hi.snapFacts side t copy hsnap with ⟨hct, hrest⟩
      refine ⟨hct, ?_, ?_⟩
      · intro hrole
        rcases hrest.1 hrole with ⟨hrcr, hAnsSelf, hAnsPeer, hresp, hinit⟩
        refine ⟨hrcr, ?_, ?_, ?_, ?_⟩
        · rw [hmachSelf]
          simpa [Answered, hp.answerLog] using hAnsSelf
        · rw [hmachPeer]; exact hAnsPeer
        · rw [huuid side]; exact hresp
        · rw [huuid side.peer]; exact hinit
      · intro hrole
        rcases hrest.2 hrole with ⟨hinit, hresp⟩
        refine ⟨?_, ?_⟩
        · rw [huuid side]; exact hinit
        · rw [huuid side.peer]; exact hresp
    · intro t copy hsnap
      rcases hi.snapFacts side.peer t copy hsnap with ⟨hct, hrest⟩
      refine ⟨hct, ?_, ?_⟩
      · intro hrole
        rcases hrest.1 hrole with ⟨hrcr, hAnsSelf, hAnsPeer, hresp, hinit⟩
        refine ⟨hrcr, ?_, ?_, ?_, ?_⟩
        · rw [hmachPeer]; exact hAnsSelf
        · rw [hmachPeerPeer]
          simpa [Answered, hp.answerLog, peer_peer] using hAnsPeer
        · rw [huuid side.peer]; exact hresp
        · rw [huuid side.peer.peer]; exact hinit
      · intro hrole
        rcases hrest.2 hrole with ⟨hinit, hresp⟩
        refine ⟨?_, ?_⟩
        · rw [huuid side.peer]; exact hinit
        · rw [huuid side.peer.peer]; exact hresp
  · -- activesAnswered
    refine forall_side_upd_state hmach (P := fun _ m => ∀ a ∈ m.actives,
      Answered s'.I a.transcript ∧ Answered s'.R a.transcript) ?_ ?_
    · intro a ha
      rw [hp.actives] at ha
      rw [hs']
      rcases hi.activesAnswered side a ha with ⟨hI, hR⟩
      exact ⟨answered_upd_I hp.uuid hansSubset hI, answered_upd_R hp.uuid hansSubset hR⟩
    · intro a ha
      rw [hs']
      rcases hi.activesAnswered side.peer a ha with ⟨hI, hR⟩
      exact ⟨answered_upd_I hp.uuid hansSubset hI, answered_upd_R hp.uuid hansSubset hR⟩
  · -- activesAcl
    refine forall_side_upd_state hmach (P := fun _ m => ∀ a ∈ m.actives,
      ∃ g : Grants, lastAnswer m a.transcript = some g ∧ a.acl = aclOf g) ?_ ?_
    · intro a ha
      rw [hp.actives] at ha
      rcases hi.activesAcl side a ha with ⟨g, hlast, hacl⟩
      refine ⟨g, ?_, hacl⟩
      simpa [lastAnswer, hp.answerLog] using hlast
    · intro a ha
      rcases hi.activesAcl side.peer a ha with ⟨g, hlast, hacl⟩
      exact ⟨g, hlast, hacl⟩
  · -- noResidue
    refine forall_side_upd_state hmach (P := fun _ m => ∀ t : Transcript,
      (t ∈ m.rejectLog ∨ t ∈ m.expireLog ∨ ∃ p ∈ m.pendings, p.transcript = t ∧ isExpired p s'.clock) →
      ((∀ p ∈ m.pendings, p.transcript = t → isExpired p s'.clock) ∧
        (∀ a ∈ m.actives, a.transcript ≠ t))) ?_ ?_
    · intro t hlog
      rw [hclock] at hlog ⊢
      rw [hp.rejectLog, hp.expireLog] at hlog
      rw [hp.pendings] at hlog ⊢
      rw [hp.actives] at ⊢
      exact hi.noResidue side t hlog
    · intro t hlog
      rw [hclock] at hlog ⊢
      exact hi.noResidue side.peer t hlog

/-! ### Initial state -/

theorem inv_init {uuidI uuidR : String} (hne : uuidI ≠ uuidR) : Inv (initialState uuidI uuidR) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · -- uuidNe
    simpa [initialState] using hne
  · -- netUuids
    intro env henv
    simp [initialState, send] at henv
  · -- msgConsistent
    intro env henv
    simp [initialState] at henv
  · -- tReqDst
    intro env henv pid t ht
    simp [initialState] at henv
  · -- tCommitDst
    intro env henv pid t ht
    simp [initialState] at henv
  · -- pendPidDistinct
    intro sd
    cases sd <;> simp [initialState, GlobalState.machine, pairwise_nil]
  · -- activePeerDistinct
    intro sd
    cases sd <;> simp [initialState, GlobalState.machine, pairwise_nil]
  · -- activeNoPending
    intro sd a ha p hp
    cases sd <;> simp [initialState, GlobalState.machine] at ha
  · -- pendingInIndex
    intro sd p hp
    cases sd <;> simp [initialState, GlobalState.machine] at hp
  · -- activeInIndex
    intro sd a ha
    cases sd <;> simp [initialState, GlobalState.machine] at ha
  · -- logInIndex
    intro sd
    cases sd <;> simp [initialState, GlobalState.machine, inIndex]
  · -- roleUuid
    intro sd p hp
    cases sd <;> simp [initialState, GlobalState.machine] at hp
  · -- acceptedLatest
    intro sd p hp g hacc
    cases sd <;> simp [initialState, GlobalState.machine] at hp
  · -- respConfirmAnswered
    intro sd p hp hrole hrcr
    cases sd <;> simp [initialState, GlobalState.machine] at hp
  · -- netConfirmAnswered
    intro env henv pid t ht
    simp [initialState] at henv
  · -- netCommitAckAnswered
    intro env henv pid t ht
    simp [initialState] at henv
  · -- snapFacts
    intro sd t copy hsnap
    cases sd <;> simp [initialState, GlobalState.machine] at hsnap
  · -- activesAnswered
    intro sd a ha
    cases sd <;> simp [initialState, GlobalState.machine] at ha
  · -- activesAcl
    intro sd a ha
    cases sd <;> simp [initialState, GlobalState.machine] at ha
  · -- noResidue
    intro sd t hlog
    cases sd <;> simp [initialState, GlobalState.machine] at hlog


/-! ### Step preservation -/

/-! #### `openWindow` (uses `inv_upd_master`) -/

theorem inv_step_openWindow {s s' : GlobalState} {side : Side} {duration : Nat}
    (hi : Inv s) (hstep : step? false s (.openWindow side duration) = some s') : Inv s' := by
  simp [Step.step?, Service.openPairingWindow] at hstep
  subst s'
  let m' : MachineState := { (s.machine side) with windowUntil := s.clock + duration }
  have hm'_uuid : m'.uuid = (s.machine side).uuid := rfl
  have hm'_pendings : m'.pendings = (s.machine side).pendings := rfl
  have hm'_actives : m'.actives = (s.machine side).actives := rfl
  have hm'_answerLog : m'.answerLog = (s.machine side).answerLog := rfl
  have hm'_rejectLog : m'.rejectLog = (s.machine side).rejectLog := rfl
  have hm'_expireLog : m'.expireLog = (s.machine side).expireLog := rfl
  have hm'_pairingIndex : m'.pairingIndex = (s.machine side).pairingIndex := rfl
  have hm'_transportSnap : m'.transportSnap = (s.machine side).transportSnap := rfl
  apply inv_upd_master (s := s) (s' := s.updateMachine side m') (side := side) (m' := m')
    (NET := s.net) (UP := s.usedPids) (UN := s.usedNonces)
  · cases side <;> rfl
  · exact ⟨hm'_uuid, hm'_pendings, hm'_actives, hm'_answerLog, hm'_rejectLog, hm'_expireLog, hm'_pairingIndex, hm'_transportSnap⟩
  · have hn := netFields_of_inv hi
    have hnet : (s.updateMachine side m').net = s.net := by cases side <;> rfl
    have hIuuid : (s.updateMachine side m').I.uuid = s.I.uuid := by
      cases side <;> simp [GlobalState.updateMachine, GlobalState.machine, m']
    have hRuuid : (s.updateMachine side m').R.uuid = s.R.uuid := by
      cases side <;> simp [GlobalState.updateMachine, GlobalState.machine, m']
    have hIlog : (s.updateMachine side m').I.answerLog = s.I.answerLog := by
      cases side <;> simp [GlobalState.updateMachine, GlobalState.machine, m']
    have hRlog : (s.updateMachine side m').R.answerLog = s.R.answerLog := by
      cases side <;> simp [GlobalState.updateMachine, GlobalState.machine, m']
    exact netFields_same hIuuid hRuuid hIlog hRlog hnet hn
  · exact hi


/-! #### `requestPair` (direct field-by-field proof) -/

theorem inv_step_requestPair {s s' : GlobalState} {side : Side} {pairingId initiatorNonce : String}
    (hi : Inv s) (hstep : step? false s (.requestPair side pairingId initiatorNonce) = some s') : Inv s' := by
  simp [Step.step?] at hstep
  delta Service.requestPair at hstep
  split at hstep
  · simp at hstep
  · split at hstep
    · simp at hstep
    · injection hstep with hstep
      rw [← hstep]
      simp [Service.send, GlobalState.updateMachine, GlobalState.machine, GlobalState.peerUuidOf, Side.peer]
      cases side
      · simp [GlobalState.updateMachine, GlobalState.machine, Side.peer]
        let env : Envelope := { src := s.I.uuid, dst := s.R.uuid, msg := .start pairingId initiatorNonce s.I.uuid }
        refine {
          uuidNe := by simpa using hi.uuidNe
          netUuids := by
            intro e he; simp at he; rcases he with (he | he)
            · simpa using hi.netUuids e he
            · subst e; exact ⟨by simp [env, GlobalState.machine], by simp [env, GlobalState.machine, GlobalState.peerUuidOf, Side.peer], by
                simp [env, GlobalState.machine, GlobalState.peerUuidOf, Side.peer, hi.uuidNe, Ne.symm hi.uuidNe]⟩
          msgConsistent := by
            intro e he; simp at he; rcases he with (he | he)
            · simpa using hi.msgConsistent e he
            · subst e; simp [env, MsgConsistent]
          tReqDst := by
            intro e he pid t ht; simp at he; rcases he with (he | he)
            · simpa using hi.tReqDst e he pid t ht
            · subst e; simp [env] at ht
          tCommitDst := by
            intro e he pid t ht; simp at he; rcases he with (he | he)
            · simpa using hi.tCommitDst e he pid t ht
            · subst e; simp [env] at ht
          pendPidDistinct := by
            intro sd; cases sd
            · simpa [GlobalState.machine] using hi.pendPidDistinct .I
            · simpa [GlobalState.machine] using hi.pendPidDistinct .R
          activePeerDistinct := by
            intro sd; cases sd
            · simpa [GlobalState.machine] using hi.activePeerDistinct .I
            · simpa [GlobalState.machine] using hi.activePeerDistinct .R
          activeNoPending := by
            intro sd a ha p hp; cases sd
            · simpa [GlobalState.machine] using hi.activeNoPending .I a ha p hp
            · simpa [GlobalState.machine] using hi.activeNoPending .R a ha p hp
          pendingInIndex := by
            intro sd p hp; cases sd
            · simpa [GlobalState.machine, inIndex] using hi.pendingInIndex .I p hp
            · simpa [GlobalState.machine, inIndex] using hi.pendingInIndex .R p hp
          activeInIndex := by
            intro sd a ha; cases sd
            · simpa [GlobalState.machine, inIndex] using hi.activeInIndex .I a ha
            · simpa [GlobalState.machine, inIndex] using hi.activeInIndex .R a ha
          logInIndex := by
            intro sd; cases sd
            · simpa [GlobalState.machine, inIndex] using hi.logInIndex .I
            · simpa [GlobalState.machine, inIndex] using hi.logInIndex .R
          roleUuid := by
            intro sd p hp; cases sd
            · simpa [GlobalState.machine, GlobalState.uuidOf, RoleUuid, Side.peer] using hi.roleUuid .I p hp
            · simpa [GlobalState.machine, GlobalState.uuidOf, RoleUuid, Side.peer] using hi.roleUuid .R p hp
          acceptedLatest := by
            intro sd p hp g hacc; cases sd
            · simpa [GlobalState.machine, lastAnswer] using hi.acceptedLatest .I p hp g hacc
            · simpa [GlobalState.machine, lastAnswer] using hi.acceptedLatest .R p hp g hacc
          respConfirmAnswered := by
            intro sd p hp hrole hrcr; cases sd
            · simpa [GlobalState.machine, Answered, Side.peer] using hi.respConfirmAnswered .I p hp hrole hrcr
            · simpa [GlobalState.machine, Answered, Side.peer] using hi.respConfirmAnswered .R p hp hrole hrcr
          netConfirmAnswered := by
            intro e he pid t ht; simp at he; rcases he with (he | he)
            · have h := hi.netConfirmAnswered e he pid t ht
              unfold Answered machineOf at h ⊢
              by_cases hsrc : e.src = s.I.uuid
              · simp [hsrc] at h ⊢; exact h
              · simp [hsrc] at h ⊢; exact h
            · subst e; simp [env] at ht
          netCommitAckAnswered := by
            intro e he pid t ht; simp at he; rcases he with (he | he)
            · have h := hi.netCommitAckAnswered e he pid t ht
              unfold Answered machineOf at h ⊢
              by_cases hsrc : e.src = s.I.uuid
              · simp [hsrc] at h ⊢; exact h
              · simp [hsrc] at h ⊢; exact h
            · subst e; simp [env] at ht
          snapFacts := by
            intro sd t copy hsnap; cases sd
            · simpa [GlobalState.machine, GlobalState.uuidOf, Side.peer, Answered] using hi.snapFacts .I t copy hsnap
            · simpa [GlobalState.machine, GlobalState.uuidOf, Side.peer, Answered] using hi.snapFacts .R t copy hsnap
          activesAnswered := by
            intro sd a ha; cases sd
            · simpa [GlobalState.machine, Answered] using hi.activesAnswered .I a ha
            · simpa [GlobalState.machine, Answered] using hi.activesAnswered .R a ha
          activesAcl := by
            intro sd a ha; cases sd
            · simpa [GlobalState.machine, lastAnswer] using hi.activesAcl .I a ha
            · simpa [GlobalState.machine, lastAnswer] using hi.activesAcl .R a ha
          noResidue := by
            intro sd t hlog; cases sd
            · simpa [GlobalState.machine] using hi.noResidue .I t hlog
            · simpa [GlobalState.machine] using hi.noResidue .R t hlog
        }
      · simp [GlobalState.updateMachine, GlobalState.machine, Side.peer]
        let env : Envelope := { src := s.R.uuid, dst := s.I.uuid, msg := .start pairingId initiatorNonce s.R.uuid }
        refine {
          uuidNe := by simpa using hi.uuidNe
          netUuids := by
            intro e he; simp at he; rcases he with (he | he)
            · simpa using hi.netUuids e he
            · subst e; exact ⟨by simp [env, GlobalState.machine], by simp [env, GlobalState.machine, GlobalState.peerUuidOf, Side.peer], by
                simp [env, GlobalState.machine, GlobalState.peerUuidOf, Side.peer, hi.uuidNe, Ne.symm hi.uuidNe]⟩
          msgConsistent := by
            intro e he; simp at he; rcases he with (he | he)
            · simpa using hi.msgConsistent e he
            · subst e; simp [env, MsgConsistent]
          tReqDst := by
            intro e he pid t ht; simp at he; rcases he with (he | he)
            · simpa using hi.tReqDst e he pid t ht
            · subst e; simp [env] at ht
          tCommitDst := by
            intro e he pid t ht; simp at he; rcases he with (he | he)
            · simpa using hi.tCommitDst e he pid t ht
            · subst e; simp [env] at ht
          pendPidDistinct := by
            intro sd; cases sd
            · simpa [GlobalState.machine] using hi.pendPidDistinct .I
            · simpa [GlobalState.machine] using hi.pendPidDistinct .R
          activePeerDistinct := by
            intro sd; cases sd
            · simpa [GlobalState.machine] using hi.activePeerDistinct .I
            · simpa [GlobalState.machine] using hi.activePeerDistinct .R
          activeNoPending := by
            intro sd a ha p hp; cases sd
            · simpa [GlobalState.machine] using hi.activeNoPending .I a ha p hp
            · simpa [GlobalState.machine] using hi.activeNoPending .R a ha p hp
          pendingInIndex := by
            intro sd p hp; cases sd
            · simpa [GlobalState.machine, inIndex] using hi.pendingInIndex .I p hp
            · simpa [GlobalState.machine, inIndex] using hi.pendingInIndex .R p hp
          activeInIndex := by
            intro sd a ha; cases sd
            · simpa [GlobalState.machine, inIndex] using hi.activeInIndex .I a ha
            · simpa [GlobalState.machine, inIndex] using hi.activeInIndex .R a ha
          logInIndex := by
            intro sd; cases sd
            · simpa [GlobalState.machine, inIndex] using hi.logInIndex .I
            · simpa [GlobalState.machine, inIndex] using hi.logInIndex .R
          roleUuid := by
            intro sd p hp; cases sd
            · simpa [GlobalState.machine, GlobalState.uuidOf, RoleUuid, Side.peer] using hi.roleUuid .I p hp
            · simpa [GlobalState.machine, GlobalState.uuidOf, RoleUuid, Side.peer] using hi.roleUuid .R p hp
          acceptedLatest := by
            intro sd p hp g hacc; cases sd
            · simpa [GlobalState.machine, lastAnswer] using hi.acceptedLatest .I p hp g hacc
            · simpa [GlobalState.machine, lastAnswer] using hi.acceptedLatest .R p hp g hacc
          respConfirmAnswered := by
            intro sd p hp hrole hrcr; cases sd
            · simpa [GlobalState.machine, Answered, Side.peer] using hi.respConfirmAnswered .I p hp hrole hrcr
            · simpa [GlobalState.machine, Answered, Side.peer] using hi.respConfirmAnswered .R p hp hrole hrcr
          netConfirmAnswered := by
            intro e he pid t ht; simp at he; rcases he with (he | he)
            · have h := hi.netConfirmAnswered e he pid t ht
              unfold Answered machineOf at h ⊢
              by_cases hsrc : e.src = s.I.uuid
              · simp [hsrc] at h ⊢; exact h
              · simp [hsrc] at h ⊢; exact h
            · subst e; simp [env] at ht
          netCommitAckAnswered := by
            intro e he pid t ht; simp at he; rcases he with (he | he)
            · have h := hi.netCommitAckAnswered e he pid t ht
              unfold Answered machineOf at h ⊢
              by_cases hsrc : e.src = s.I.uuid
              · simp [hsrc] at h ⊢; exact h
              · simp [hsrc] at h ⊢; exact h
            · subst e; simp [env] at ht
          snapFacts := by
            intro sd t copy hsnap; cases sd
            · simpa [GlobalState.machine, GlobalState.uuidOf, Side.peer, Answered] using hi.snapFacts .I t copy hsnap
            · simpa [GlobalState.machine, GlobalState.uuidOf, Side.peer, Answered] using hi.snapFacts .R t copy hsnap
          activesAnswered := by
            intro sd a ha; cases sd
            · simpa [GlobalState.machine, Answered] using hi.activesAnswered .I a ha
            · simpa [GlobalState.machine, Answered] using hi.activesAnswered .R a ha
          activesAcl := by
            intro sd a ha; cases sd
            · simpa [GlobalState.machine, lastAnswer] using hi.activesAcl .I a ha
            · simpa [GlobalState.machine, lastAnswer] using hi.activesAcl .R a ha
          noResidue := by
            intro sd t hlog; cases sd
            · simpa [GlobalState.machine] using hi.noResidue .I t hlog
            · simpa [GlobalState.machine] using hi.noResidue .R t hlog
        }

end Proofs
