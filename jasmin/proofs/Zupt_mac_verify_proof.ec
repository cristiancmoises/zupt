(* ZUPT — Functional correctness of zupt_mac_verify_ct (EasyCrypt)
 * Copyright (c) 2026 Cristian Cezar Moisés
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *)
require import AllCore IntDiv CoreMap List Distr.
from Jasmin require import JModel_x86.
require import Zupt_mac_verify.

(* The i-th 64-bit word of a 32-byte buffer. *)
op word (mem : global_mem_t) (p : W64.t) (i : int) =
  loadW64 mem (W64.to_uint (p + W64.of_int (8 * i))).

lemma xor_eq0 (x y : W64.t) : (x `^` y = W64.zero) <=> x = y.
proof.
split; last by move=> ->; rewrite W64.xorwK.
move=> h.
by rewrite -(W64.xorw0 x) -(W64.xorwK y) W64.xorwA h W64.xorwC W64.xorw0.
qed.

lemma or_eq0 (x y : W64.t) :
  (x `|` y = W64.zero) <=> (x = W64.zero /\ y = W64.zero).
proof.
split; last by move=> [-> ->]; rewrite W64.orw0.
move=> h; split; apply W64.wordP => i hi;
  have := congr1 (fun (w : W64.t) => w.[i]) _ _ h => /=;
  smt(W64.orwE W64.zerowE).
qed.

(* The result is zero exactly when the two 32-byte authenticators are equal,
   and memory is unchanged. *)
lemma mac_verify_correct (e a : W64.t) (m : global_mem_t) :
  hoare [ M.zupt_mac_verify_ct :
    expected_ptr = e /\ actual_ptr = a /\ Glob.mem = m
    ==>
    Glob.mem = m /\
    (res = W64.zero <=> (forall i, 0 <= i < 4 => word m e i = word m a i)) ].
proof.
proc.
while (0 <= i <= 4 /\ expected_ptr = e /\ actual_ptr = a /\ Glob.mem = m /\
       (diff = W64.zero <=> (forall j, 0 <= j < i => word m e j = word m a j))).
+ auto => /> &hr h0 _ hdiff hi.
  split; first smt().
  split.
  + move=> h j hj0 hj1.
    have [hd hx] := iffLR _ _ (or_eq0 _ _) h.
    case: (j < i{hr}) => hji; first by have := iffLR _ _ hdiff hd; smt().
    have -> : j = i{hr} by smt().
    by rewrite /word; apply (iffLR _ _ (xor_eq0 _ _)).
  move=> hall; apply (iffRL _ _ (or_eq0 _ _)); split.
  + by apply (iffRL _ _ hdiff) => j hj; have := hall j; smt().
  apply (iffRL _ _ (xor_eq0 _ _)).
  by have := hall i{hr} _; [smt() | rewrite /word].
auto => />; split; first smt().
move=> diff i hstop h0 h4 hdiff; split.
+ by move=> hd j hj0 hj1; have := iffLR _ _ hdiff hd; smt().
by move=> hall; apply (iffRL _ _ hdiff) => j hj; have := hall j; smt().
qed.
