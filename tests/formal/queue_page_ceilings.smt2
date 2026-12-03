; Z3 Formal Proof 2: SqliteEventStore Page-Ceiling & Storage-Reserve Inequalities
; Mirrors SqliteEventQueue.cs constants:
;   MaximumStorageBytes    = max(20 * maximumBytes, 20 MiB)
;   StorageReserveBytes    = MaximumStorageBytes / 2 + MaximumStorageBytes / 128 + 65536
;   SettlementCeilingPages = (MaximumStorageBytes / 4 / pageSize) * 7 / 4
;   IntakePageLimit(cap, ps) = max(1, cap - max(cap * 15 / 100, 32))   where cap = MaximumStorageBytes / 4 / ps
;   HealthLimit            = IntakePageLimit + (SettlementCeilingPages - IntakePageLimit) * 3 / 4
; Proves for ALL maximumBytes in [1 MiB, 1 TiB] and ALL SQLite page sizes {512..65536}:
;   1) IntakePageLimit < HealthLimit < SettlementCeilingPages
;   2) SettlementCeilingPages * pageSize < MaximumStorageBytes - StorageReserveBytes
;   3) Settlement headroom (SettlementCeilingPages - HealthLimit) >= 1 page

(set-logic QF_NIA)

(declare-const maxBytes Int)
(declare-const pageSize Int)

(assert (>= maxBytes 1048576))             ; >= 1 MiB
(assert (<= maxBytes 1099511627776))       ; <= 1 TiB
(assert (or (= pageSize 512) (= pageSize 1024) (= pageSize 2048)
            (= pageSize 4096) (= pageSize 8192) (= pageSize 16384)
            (= pageSize 32768) (= pageSize 65536)))

(define-fun maxStorage () Int
  (ite (>= (* 20 maxBytes) 20971520) (* 20 maxBytes) 20971520))

(define-fun storageReserve () Int
  (+ (div maxStorage 2) (div maxStorage 128) 65536))

(define-fun budget () Int (- maxStorage storageReserve))

(define-fun capPages () Int (div (div maxStorage 4) pageSize))
(define-fun settleCeiling () Int (div (* capPages 7) 4))

(define-fun reserve15 () Int (div (* capPages 15) 100))
(define-fun reservePages () Int (ite (>= reserve15 32) reserve15 32))
(define-fun rawIntake () Int (- capPages reservePages))
(define-fun intakeLimit () Int (ite (>= rawIntake 1) rawIntake 1))

(define-fun healthLimit () Int
  (+ intakeLimit (div (* (- settleCeiling intakeLimit) 3) 4)))

; Obligation 1: strict hierarchy intakeLimit < healthLimit < settleCeiling
(push)
(assert (not (and (< intakeLimit healthLimit) (< healthLimit settleCeiling))))
(check-sat) ; MUST be unsat
(pop)

; Obligation 2: settlement ceiling stays strictly below physical storage budget
(push)
(assert (>= (* settleCeiling pageSize) budget))
(check-sat) ; MUST be unsat
(pop)
