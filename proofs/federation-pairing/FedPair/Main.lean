import FedPair.Basic
import FedPair.Store
import FedPair.Service
import FedPair.Step
import Lean.Data.Json

/-!
## Executable model (`fed-pair-model`)

Reads a scenario as JSON on stdin, runs the deterministic scheduler over
`Step.step?`, and writes the predicted per-side outcomes as JSON on stdout.
The link test (`packages/coding-agent/test/federation-pairing-model-link.test.ts`)
drives two real `FederationService` instances through the same operator-action
sequences and compares the real outcomes with these predictions.

Input:
```json
{
  "uuidI": "machine-I", "uuidR": "machine-R",
  "pendingMs": 2000, "confirmRetryMs": 50, "finalMs": 1500,
  "bothInitiate": false,
  "actions": [
    { "side": "I", "op": "accept", "pairingId": "*", "atMs": 0, "message": true, "revive": false },
    { "side": "R", "op": "reject", "pairingId": "*", "atMs": 100 }
  ]
}
```
`pairingId: "*"` resolves to the side's live pending at action time (a real
`acceptPair`/`rejectPair` on an unknown pairing throws and changes nothing,
which the model mirrors as the identity step). `op` is `"accept"`, `"reject"`
or `"none"` (operator never answers; only the clock advances).
-/

namespace FedPairMain

open Step GlobalState Service Store Lean

structure OpAction where
  side : Side
  op : String
  pairingId : String
  atMs : Nat
  message : Bool
  revive : Bool

structure Input where
  uuidI : String
  uuidR : String
  pendingMs : Nat
  confirmRetryMs : Nat
  finalMs : Nat
  bothInitiate : Bool
  actions : List OpAction

def getStr (j : Json) (k : String) (d : String) : String :=
  match j.getObjVal? k with
  | .ok v => match v.getStr? with
    | .ok s => s
    | .error _ => d
  | .error _ => d

def getNat (j : Json) (k : String) (d : Nat) : Nat :=
  match j.getObjVal? k with
  | .ok v => match v.getNat? with
    | .ok n => n
    | .error _ => d
  | .error _ => d

def getBool (j : Json) (k : String) (d : Bool) : Bool :=
  match j.getObjVal? k with
  | .ok v => match v.getBool? with
    | .ok b => b
    | .error _ => d
  | .error _ => d

def parseSide (s : String) : Side :=
  if s == "R" then .R else .I

def parseAction (j : Json) : OpAction :=
  { side := parseSide (getStr j "side" "I")
    op := getStr j "op" "none"
    pairingId := getStr j "pairingId" "*"
    atMs := getNat j "atMs" 0
    message := getBool j "message" false
    revive := getBool j "revive" false }

def parseInput (src : String) : Except String Input := do
  let j ← Json.parse src
  let arr ← match j.getObjVal? "actions" with
    | .ok v => v.getArr?
    | .error e => .error e
  pure
    { uuidI := getStr j "uuidI" "machine-I"
      uuidR := getStr j "uuidR" "machine-R"
      pendingMs := getNat j "pendingMs" 2000
      confirmRetryMs := getNat j "confirmRetryMs" 50
      finalMs := getNat j "finalMs" 1500
      bothInitiate := getBool j "bothInitiate" false
      actions := (arr.toList.map parseAction) }

/-! ### Scheduler -/

/-- Resolve `"*"` to the side's live pending pairingId, if any. -/
def resolvePid (s : GlobalState) (side : Side) (pid : String) : Option String :=
  if pid != "*" then some pid
  else
    let m := s.machine side
    match m.pendings.find? (fun p => !isExpired p s.clock) with
    | some p => some p.transcript.pairingId
    | none => none

def applyAction (s : GlobalState) (a : OpAction) : GlobalState :=
  match resolvePid s a.side a.pairingId with
  | none => s
  | some pid =>
    match a.op with
    | "accept" =>
      (step? false s (.opAccept a.side pid { message := a.message, revive := a.revive })).getD s
    | "reject" => (step? false s (.opReject a.side pid)).getD s
    | _ => s

/-- Deliver the first deliverable envelope in network order; `start` frames go
through `deliverStart` with a fresh responder nonce (randomBase64Url(16) in the
implementation). -/
partial def tryDeliver (s : GlobalState) (nonceCtr : Nat) : Option (GlobalState × Nat) :=
  let rec go (idx : Nat) : Option (GlobalState × Nat) :=
    match listGet? s.net idx with
    | none => none
    | some env =>
      match env.msg with
      | .start _ _ _ =>
        let nonceR := "nR-" ++ toString nonceCtr
        match step? false s (.deliverStart idx nonceR) with
        | some s' => some (s', nonceCtr + 1)
        | none => go (idx + 1)
      | _ =>
        match step? false s (.deliver idx) with
        | some s' => some (s', nonceCtr)
        | none => go (idx + 1)
  go 0

/-- Candidate (side, pairingId) pairs for the timer-driven steps. -/
def candidates (s : GlobalState) : List (Side × String) :=
  (s.I.loops.map (fun l => (.I, l.pairingId))) ++ (s.R.loops.map (fun l => (.R, l.pairingId))) ++
  (s.I.pendings.map (fun p => (.I, p.transcript.pairingId))) ++
  (s.R.pendings.map (fun p => (.R, p.transcript.pairingId)))

/-- Timer-driven steps in priority order: confirm send, transport start, loop
retry, loop exit, expiry sweep. -/
def tryTimers (s : GlobalState) : Option GlobalState :=
  let rec first (f : Side → String → Option GlobalState) : List (Side × String) → Option GlobalState
    | [] => none
    | (side, pid) :: rest =>
      match f side pid with
      | some s' => some s'
      | none => first f rest
  match first (fun side pid => step? false s (.confirmSend side pid)) (candidates s) with
  | some s' => some s'
  | none =>
    match first (fun side pid => step? false s (.transportStart side pid)) (candidates s) with
    | some s' => some s'
    | none =>
      match first (fun side pid => step? false s (.loopRetry side pid)) (candidates s) with
      | some s' => some s'
      | none =>
        match first (fun side pid => step? false s (.loopExit side pid)) (candidates s) with
        | some s' => some s'
        | none => first (fun side pid => step? false s (.sweep side pid)) (candidates s)

/-- The event loop: due operator actions first, then network delivery in send
order, then timer steps, then a 1ms clock tick. -/
partial def eventLoop (s : GlobalState) (actions : List OpAction) (nonceCtr : Nat)
    (endTime : Nat) (fuel : Nat) : GlobalState :=
  if fuel = 0 then s
  else
    match actions with
    | a :: rest =>
      if s.clock >= a.atMs then
        eventLoop (applyAction s a) rest nonceCtr endTime (fuel - 1)
      else stepNet s actions nonceCtr endTime fuel
    | [] => stepNet s actions nonceCtr endTime fuel
where
  stepNet (s : GlobalState) (actions : List OpAction) (nonceCtr : Nat) (endTime : Nat) (fuel : Nat) : GlobalState :=
    match tryDeliver s nonceCtr with
    | some (s', nc') => eventLoop s' actions nc' endTime (fuel - 1)
    | none =>
      match tryTimers s with
      | some s' => eventLoop s' actions nonceCtr endTime (fuel - 1)
      | none =>
        if s.clock < endTime then
          eventLoop { s with clock := s.clock + 1 } actions nonceCtr endTime (fuel - 1)
        else s

/-- Run a scenario. -/
def run (inp : Input) : GlobalState :=
  let windowMs := inp.pendingMs + inp.finalMs + 60000
  let s0 : GlobalState :=
    { initialState inp.uuidI inp.uuidR with
      pendingTtl := inp.pendingMs
      confirmRetry := inp.confirmRetryMs }
  -- Phase 1 (mirrors `await requestPair(...)`): open the window(s), request,
  -- and settle the handshake frames without advancing the clock.
  let s1 := (step? false s0 (.openWindow .R windowMs)).getD s0
  let s2 :=
    if inp.bothInitiate then
      let s1' := (step? false s1 (.openWindow .I windowMs)).getD s1
      (step? false s1' (.requestPair .R "pid-B" "nI-B")).getD s1'
    else s1
  let s3 := (step? false s2 (.requestPair .I "pid-A" "nI-A")).getD s2
  let handshakeFuel := 200
  let rec settle (s : GlobalState) (nc : Nat) (fuel : Nat) : GlobalState × Nat :=
    if fuel = 0 then (s, nc)
    else
      match tryDeliver s nc with
      | some (s', nc') => settle s' nc' (fuel - 1)
      | none => (s, nc)
  let (s4, nc) := settle s3 0 handshakeFuel
  -- Phase 2: timed operator actions + network/timer steps + clock.
  let maxAt := inp.actions.foldl (fun m a => max m a.atMs) 0
  let endTime := maxAt + inp.finalMs
  eventLoop s4 inp.actions nc endTime 200000

/-! ### Report -/

def outcomeState : Outcome → String
  | .pending => "pending"
  | .active => "active"
  | .rejectedLocal => "rejected-local"
  | .rejectedRemote => "rejected-remote"
  | .expired => "expired"
  | .superseded _ => "superseded"
  | .failed => "failed"

def outcomeBy : Outcome → String
  | .superseded w => w
  | _ => ""

def aclJson (a : Acl) : Json :=
  Json.mkObj
    [ ("presence", Json.bool a.presence)
    , ("message", Json.bool a.message)
    , ("revive", Json.bool a.revive) ]

def sideReport (s : GlobalState) (side : Side) : Json :=
  let m := s.machine side
  let pids := (m.pairingIndex.map (fun e => e.1)).eraseDups
  let entries := pids.map fun pid =>
    let t := (m.pairingIndex.find? (fun e => e.1 == pid)).map (fun e => e.2)
    let outcome := t.map (fun t => pairingOutcome m t s.clock)
    let active := m.actives.find? (fun a => a.transcript.pairingId == pid)
    let fields : List (String × Json) :=
      [ ("pairingId", Json.str pid)
      , ("state", Json.str (outcome.map outcomeState |>.getD "failed"))
      , ("by", Json.str (outcome.map outcomeBy |>.getD "")) ] ++
      (match active with
      | some a =>
        [ ("peer", Json.str a.peerUuid)
        , ("acl", aclJson a.acl) ]
      | none => [])
    Json.mkObj fields
  Json.mkObj
    [ ("pairings", Json.arr (entries.toArray))
    , ("activeCount", Json.num (m.actives.length))
    , ("pendingCount", Json.num (m.pendings.length)) ]

def report (s : GlobalState) : Json :=
  Json.mkObj
    [ ("I", sideReport s .I)
    , ("R", sideReport s .R)
    , ("clock", Json.num s.clock) ]

end FedPairMain

open FedPairMain

def main (args : List String) : IO Unit := do
  let src ← (← IO.getStdin).readToEnd
  match parseInput src with
  | .error e =>
    IO.eprintln s!"bad input: {e}"
    IO.Process.exit 1
  | .ok inp =>
    let s := run inp
    IO.println (Lean.Json.compress (report s))
