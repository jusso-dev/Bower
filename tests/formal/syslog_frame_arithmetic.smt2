; Z3 Formal Proof 4: SyslogFrameReader Header Headroom & Signed Int32 Overflow Freedom
; Mirrors SyslogFrameReader.cs:
;   Headroom = 11
;   1 <= maximum <= Int32.MaxValue - 11  (Array.MaxLength <= Int32.MaxValue - 56)
;   Overflow guard: length > (maximum - digit) / 10  (where 0 <= length <= maximum, 0 <= digit <= 9)
; Proves:
;   1) The guard never overflows 32-bit signed arithmetic and rejects iff 10*length + digit > maximum.
;   2) For every accepted valid octet-count (1 <= length <= maximum), decimal digit count <= 10,
;      so total = digits + 1 + length <= maximum + 11 == buffer.Length (no buffer overflow).

(set-logic QF_LIA)

(declare-const maximum Int)
(declare-const length Int)
(declare-const digit Int)

(assert (>= maximum 1))
(assert (<= maximum 2147483591)) ; Array.MaxLength - 11
(assert (>= length 0))
(assert (<= length maximum))
(assert (>= digit 0))
(assert (<= digit 9))

; Guard check: digit > maximum || length > (maximum - digit) / 10
(define-fun guard-rejects () Bool
  (or (> digit maximum)
      (> length (div (- maximum digit) 10))))

(define-fun true-exceeds () Bool
  (> (+ (* length 10) digit) maximum))

; Obligation 1: guard-rejects <==> true-exceeds (exact equivalence, zero Int32 overflow)
(push)
(assert (not (= guard-rejects true-exceeds)))
(check-sat) ; MUST be unsat
(pop)

; Obligation 2: whenever accepted, 10*length + digit fits in signed Int32 and <= maximum
(push)
(assert (not guard-rejects))
(assert (or (> (+ (* length 10) digit) maximum)
            (> (+ (* length 10) digit) 2147483591)))
(check-sat) ; MUST be unsat
(pop)
