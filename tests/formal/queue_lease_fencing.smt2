; Z3 Formal Proof 3: SqliteEventStore Lease-Fencing & Never-Delete-Before-Ack Safety
; Models one row's state machine:
;   state in {0=Queued, 1=Uploading, 2=Retrying, 3=Delivered, 4=DeadLettered}
;   gen >= 0 (monotonically incremented on every Lease transition)
;   ack in Bool (set true ONLY on MarkDelivered with matching gen)
;   bytes > 0; undeliveredBytes == (state == 3 ? 0 : bytes)
; Proves inductively:
;   1) Stale worker with token_gen < gen can NEVER transition Uploading -> Delivered/Retrying/DeadLettered.
;   2) PurgeDelivered (guarded by state == 3 && ack) NEVER deletes an unacknowledged row.
;   3) undeliveredBytes conservation holds across every valid transition.

(set-logic QF_LIA)

(declare-const state Int)
(declare-const gen Int)
(declare-const ack Bool)
(declare-const bytes Int)
(declare-const undeliv Int)

(declare-const state2 Int)
(declare-const gen2 Int)
(declare-const ack2 Bool)
(declare-const undeliv2 Int)

(declare-const tokenGen Int)

; State invariant Inv(state, gen, ack, bytes, undeliv)
(define-fun Inv ((s Int) (g Int) (a Bool) (b Int) (u Int)) Bool
  (and (<= 0 s) (<= s 4)
       (>= g 0)
       (> b 0)
       (= a (= s 3))
       (= u (ite (= s 3) 0 b))))

; Assume invariant holds before transition
(assert (Inv state gen ack bytes undeliv))

; Obligation 1: Stale worker fencing (tokenGen < gen cannot settle)
(push)
(assert (= state 1))
(assert (< tokenGen gen))
; Guard in SQLite: WHERE state = 1 AND lease_generation = tokenGen
(assert (and (= state 1) (= gen tokenGen)))
(check-sat) ; MUST be unsat
(pop)

; Obligation 2: Purge guard (state == 3 && ack) implies row is acknowledged & Delivered
(push)
(assert (and (= state 3) ack))
(assert (or (not ack) (not (= state 3)) (not (= undeliv 0))))
(check-sat) ; MUST be unsat
(pop)

; Obligation 3: Every valid transition preserves Inv
; Transitions:
;   T1 Lease:        (state in {0,2} or (state==1 expired)) -> state2=1, gen2=gen+1, ack2=ack, undeliv2=undeliv
;   T2 MarkDelivered:(state==1 && tokenGen==gen) -> state2=3, gen2=gen, ack2=true, undeliv2=undeliv-bytes
;   T3 MarkRetrying: (state==1 && tokenGen==gen) -> state2=2, gen2=gen, ack2=false, undeliv2=undeliv
;   T4 MarkDLQ:      (state==1 && tokenGen==gen) -> state2=4, gen2=gen, ack2=false, undeliv2=undeliv
;   T5 ReplayDLQ:    (state==4) -> state2=0, gen2=gen, ack2=false, undeliv2=undeliv
(push)
(assert
  (or
    (and (or (= state 0) (= state 1) (= state 2))
         (= state2 1) (= gen2 (+ gen 1)) (= ack2 ack) (= undeliv2 undeliv))
    (and (= state 1) (= tokenGen gen)
         (= state2 3) (= gen2 gen) (= ack2 true) (= undeliv2 (- undeliv bytes)))
    (and (= state 1) (= tokenGen gen)
         (= state2 2) (= gen2 gen) (= ack2 false) (= undeliv2 undeliv))
    (and (= state 1) (= tokenGen gen)
         (= state2 4) (= gen2 gen) (= ack2 false) (= undeliv2 undeliv))
    (and (= state 4)
         (= state2 0) (= gen2 gen) (= ack2 false) (= undeliv2 undeliv))))
(assert (not (Inv state2 gen2 ack2 bytes undeliv2)))
(check-sat) ; MUST be unsat
(pop)
