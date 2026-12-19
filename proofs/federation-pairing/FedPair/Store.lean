import FedPair.Basic

/-! ## Store mirrors (packages/coding-agent/src/irc/federation/store.ts) -/

namespace Store

open GlobalState

/-- store.ts:160-163 `pendingPeerIdentity`: the other machine in a pending. -/
def pendingPeerUuid (p : Pending) : String :=
  match p.role with
  | .initiator => p.transcript.responder
  | .responder => p.transcript.initiator

/-- store.ts:168-170 `isExpired`. -/
def isExpired (p : Pending) (now : Nat) : Bool :=
  p.expiresAt <= now

/-- store.ts:216-220 `getPending`: finds by pairingId, filters expired. -/
def getPending (m : MachineState) (pairingId : String) (now : Nat) : Option Pending :=
  m.pendings.find? (fun p => p.transcript.pairingId == pairingId && !isExpired p now)

/-- store.ts:222-226 `hasExpiredPending`. -/
def hasExpiredPending (m : MachineState) (pairingId : String) (now : Nat) : Bool :=
  m.pendings.any (fun p => p.transcript.pairingId == pairingId && isExpired p now)

/-- store.ts:228-231 `listExpiredPending`. -/
def listExpiredPending (m : MachineState) (now : Nat) : List Pending :=
  m.pendings.filter (fun p => isExpired p now)

/-- store.ts:246-250 `getActiveByPairing`. -/
def getActiveByPairing (m : MachineState) (pairingId : String) (t : Transcript) : Option Active :=
  m.actives.find? (fun a => a.transcript.pairingId == pairingId && a.transcript == t)

/-- store.ts:139-145 `preferredPending`: of two pairings with the same peer, the
one both machines keep. Same initiator: the incoming (newer) wins; otherwise the
initiator whose machine UUID sorts first wins. -/
def preferredPending (existing incoming : Pending) : Pending :=
  if existing.transcript.initiator == incoming.transcript.initiator then incoming
  else if incoming.transcript.initiator < existing.transcript.initiator then incoming
  else existing

/-- store.ts:293-345 `createPending`, branch for branch.
Omitted branches (see report): the replay-cache bound MAX_SEEN_PAIRING_IDS and
`assertNoActiveKeyConflict` (no key material in the model).
The gate `t ∉ m.pairingIndex` mirrors the replay cache plus random nonce
freshness: the same transcript can never be recorded twice at one machine
(a replayed pair_start after cache expiry gets a fresh responder nonce, hence a
different transcript; a nonce collision is 2^-128 and excluded here).
Returns the new state and the superseded losers as (loser transcript, winner pairingId). -/
def createPending (m : MachineState) (t : Transcript) (role : Role) (now ttl : Nat) :
    Option (MachineState × List (Transcript × String)) :=
  -- purge expired seenPairingIds entries (store.ts:299-301)
  let seen := m.seenPairingIds.filter (fun e => now < e.2)
  -- store.ts:302 "Pairing ID has already been used"
  if seen.any (fun e => e.1 == t.pairingId) then none
  -- store.ts:303 "Pairing already exists"
  else if m.pendings.any (fun p => p.transcript.pairingId == t.pairingId) then none
  -- freshness gate mirroring the replay cache + random nonces (see above)
  else if m.pairingIndex.any (fun e => e.2 == t) then none
  else
    let pending : Pending :=
      { transcript := t
        role := role
        createdAt := now
        expiresAt := now + ttl
        accepted := none
        remoteConfirmReceived := false }
    -- store.ts:375 seenPairingIds[pairingId] = now + max(ttlMs, PENDING_TTL_MS)
    let seen := (t.pairingId, now + max ttl 600000) :: seen
    let peerUuid := pendingPeerUuid pending
    -- store.ts:377-388 the tie-break loop; expired records are not live.
    -- Threads the survivor through the existing pendings, exactly like the TS for-loop.
    let rec loop (survivor : Pending) (rest : List Pending) (superseded : List (Transcript × String)) :
        Pending × List (Transcript × String) :=
      match rest with
      | [] => (survivor, superseded)
      | existing :: rest' =>
        if isExpired existing now || pendingPeerUuid existing != peerUuid then
          loop survivor rest' superseded
        else
          let winner := preferredPending existing survivor
          let loser := if winner == existing then survivor else existing
          loop winner rest' ((loser.transcript, winner.transcript.pairingId) :: superseded)
    let (survivor, superseded) := loop pending m.pendings []
    -- store.ts:389-393: losers removed, the new pending pushed unless it lost,
    -- and every superseded entry's `by` overwritten with the final survivor.
    let loserPids := superseded.map (fun e => e.1.pairingId)
    let superseded := superseded.map (fun e => (e.1, survivor.transcript.pairingId))
    let pendings :=
      (m.pendings.filter (fun p => !loserPids.contains p.transcript.pairingId)) ++
        if loserPids.contains pending.transcript.pairingId then [] else [pending]
    let m' :=
      { m with
        pendings := pendings
        seenPairingIds := seen
        pairingIndex := (t.pairingId, t) :: m.pairingIndex }
    some (m', superseded)

/-- store.ts:352-358 `acceptPending` (via `updatePending`, store.ts:347-355):
record the local operator's yes and the access it grants.
`updatePending` throws "Unknown or expired pairing" when the pairingId is not
stored; the caller `acceptPair` checks `getPending` first (service.ts:743-744),
so the atomic model gates on a live pending. -/
def acceptPending (m : MachineState) (pairingId : String) (grants : Grants) : Option MachineState :=
  if m.pendings.any (fun p => p.transcript.pairingId == pairingId) then
    some { m with pendings := m.pendings.map (fun p =>
      if p.transcript.pairingId == pairingId then { p with accepted := some grants } else p) }
  else none

/-- store.ts:360-367 `deletePending`: remove a pending record; false when none
was stored (already activated, rejected, or expired). -/
def deletePending (m : MachineState) (pairingId : String) : MachineState × Bool :=
  let before := m.pendings.length
  let pendings := m.pendings.filter (fun p => p.transcript.pairingId != pairingId)
  ({ m with pendings := pendings }, pendings.length < before)

/-- store.ts:394-410: the stored-record decision and ACL construction
(the body of the fixed `activate` after the early-return branch). -/
def activateStored (m : MachineState) (caller : Pending) (peerUuid : String) (now : Nat) :
    Option (MachineState × Active) :=
  match m.pendings.find? (fun p => p.transcript.pairingId == caller.transcript.pairingId) with
  | none => none -- "Unknown or expired pairing"
  | some stored =>
    if isExpired stored now then none -- "Unknown or expired pairing"
    else if stored.transcript != caller.transcript then none -- hash mismatch
    else
      match stored.accepted with
      | none => none -- "Pairing has not been accepted locally"
      | some accepted =>
        -- store.ts:401-407: ACL from the STORED accepted; presence always granted
        let active : Active :=
          { peerUuid := peerUuid
            transcript := caller.transcript
            acl := aclOf accepted }
        let actives := active :: m.actives.filter (fun a => a.peerUuid != peerUuid)
        let pendings := m.pendings.filter (fun p => p.transcript.pairingId != caller.transcript.pairingId)
        some ({ m with actives := actives, pendings := pendings }, active)

/-- store.ts:374-410 `activate` (the FIXED version, commit f00e622d53): decided
under the lock from the STORED record, never from the caller's copy.
`assertNoActiveKeyConflict` (store.ts:386) is omitted: no key material in the model.
`input.identity` is modeled as `peerUuid`. -/
def activate (m : MachineState) (caller : Pending) (peerUuid : String) (now : Nat) :
    Option (MachineState × Active) :=
  -- store.ts:388-392 early return: peer already active with this transcript
  match m.actives.find? (fun a => a.peerUuid == peerUuid) with
  | some existing =>
    if existing.transcript == caller.transcript then
      let pendings := m.pendings.filter (fun p => p.transcript.pairingId != caller.transcript.pairingId)
      some ({ m with pendings := pendings }, existing)
    else activateStored m caller peerUuid now
  | none => activateStored m caller peerUuid now

/-- The OLD `activate` (pre-fix, commit f00e622d53^): it trusted the caller's
copy of the pending — `accepted` read from `input.pending` before the lock, no
stored-record lookup, no expiry re-check. Modeled for theorem 5. -/
def activateOld (m : MachineState) (caller : Pending) (peerUuid : String) (_now : Nat) :
    Option (MachineState × Active) :=
  match caller.accepted with
  | none => none -- "Pairing has not been accepted locally" (caller's copy!)
  | some accepted =>
    match m.actives.find? (fun a => a.peerUuid == peerUuid) with
    | some existing =>
      if existing.transcript == caller.transcript then
        let pendings := m.pendings.filter (fun p => p.transcript.pairingId != caller.transcript.pairingId)
        some ({ m with pendings := pendings }, existing)
      else
        let active : Active :=
          { peerUuid := peerUuid
            transcript := caller.transcript
            acl := aclOf accepted }
        let actives := active :: m.actives.filter (fun a => a.peerUuid != peerUuid)
        let pendings := m.pendings.filter (fun p => p.transcript.pairingId != caller.transcript.pairingId)
        some ({ m with actives := actives, pendings := pendings }, active)
    | none =>
      let active : Active :=
        { peerUuid := peerUuid
          transcript := caller.transcript
          acl := aclOf accepted }
      let actives := active :: m.actives.filter (fun a => a.peerUuid != peerUuid)
      let pendings := m.pendings.filter (fun p => p.transcript.pairingId != caller.transcript.pairingId)
      some ({ m with actives := actives, pendings := pendings }, active)

/-- store.ts:425-437 `removeActiveByPairing`: remove the active peer created by
exactly this pairing; undefined when none is stored. -/
def removeActiveByPairing (m : MachineState) (pairingId : String) (t : Transcript) :
    MachineState × Option Active :=
  match m.actives.find? (fun a => a.transcript.pairingId == pairingId && a.transcript == t) with
  | none => (m, none)
  | some peer =>
    ({ m with actives := m.actives.filter (fun a => a != peer) }, some peer)

end Store
