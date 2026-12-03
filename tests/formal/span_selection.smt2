; Z3 Formal Proof 1: PrivacyEngine.SelectNonOverlapping + ApplyInOnePass
; Proves that for strictly non-empty spans (start < end), the binary-search
; overlap check against a sorted disjoint list `kept` is both sound and complete
; (accepts iff disjoint from EVERY kept interval) and preserves sorted disjointness.

(set-logic QF_LIA)

; Model a 3-element sorted disjoint list `kept`: k0 < k1 < k2
(declare-const s0 Int) (declare-const e0 Int)
(declare-const s1 Int) (declare-const e1 Int)
(declare-const s2 Int) (declare-const e2 Int)
; Candidate interval [cs, ce)
(declare-const cs Int) (declare-const ce Int)

; Preconditions: strictly non-empty and sorted pairwise disjoint
(assert (< s0 e0))
(assert (<= e0 s1))
(assert (< s1 e1))
(assert (<= e1 s2))
(assert (< s2 e2))
(assert (< cs ce))

; True semantic overlap with any kept interval [si, ei):
(define-fun overlaps ((a Int) (b Int) (c Int) (d Int)) Bool
  (and (< a d) (< c b)))

(define-fun any-overlap () Bool
  (or (overlaps cs ce s0 e0)
      (overlaps cs ce s1 e1)
      (overlaps cs ce s2 e2)))

; Exact result of binary search in SelectNonOverlapping:
; `low` = smallest index i in {0..3} such that (i == 3 or si >= ce)
(define-fun low () Int
  (ite (< s0 ce)
    (ite (< s1 ce)
      (ite (< s2 ce) 3 2)
      1)
    0))

; Algorithm's rejection predicate: low > 0 && cs < kept[low - 1].End
(define-fun algo-rejects () Bool
  (or (and (= low 1) (< cs e0))
      (and (= low 2) (< cs e1))
      (and (= low 3) (< cs e2))))

; Proof obligation 1: algo-rejects <==> any-overlap (soundness & completeness)
(push)
(assert (not (= algo-rejects any-overlap)))
(check-sat) ; MUST be unsat
(pop)

; Proof obligation 2: whenever accepted, candidate fits strictly between
; kept[low - 1] (if low > 0) and kept[low] (if low < 3), preserving sorted disjointness.
(push)
(assert (not algo-rejects))
(define-fun fits-at-low () Bool
  (and
    (=> (= low 0) (<= ce s0))
    (=> (= low 1) (and (<= e0 cs) (<= ce s1)))
    (=> (= low 2) (and (<= e1 cs) (<= ce s2)))
    (=> (= low 3) (<= e2 cs))))
(assert (not fits-at-low))
(check-sat) ; MUST be unsat
(pop)
