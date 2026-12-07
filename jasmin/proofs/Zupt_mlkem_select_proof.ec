(* ZUPT — Functional correctness of zupt_ct_select_32 (EasyCrypt)
 * Copyright (c) 2026 Cristian Cezar Moisés
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *)
require import AllCore IntDiv CoreMap List.
from Jasmin require import JModel_x86.
require import ZuptMem Zupt_mlkem_select.

(* With cond 1 the output is b, with cond 0 it is a; only the 32 output bytes
   change. *)
lemma select_correct (o x y c : W64.t) (m : global_mem_t) :
  hoare [ M.zupt_ct_select_32 :
    out_ptr = o /\ a_ptr = x /\ b_ptr = y /\ cond = c /\ Glob.mem = m /\
    (c = W64.zero \/ c = W64.one) /\ fits o 32 /\ fits x 32 /\ fits y 32 /\
    apart o x 32 /\ apart o y 32
    ==>
    (forall i, 0 <= i < 4 =>
       word Glob.mem o i = if c = W64.one then word m y i else word m x i) /\
    (forall k, ! (W64.to_uint o <= k < W64.to_uint o + 32) => Glob.mem.[k] = m.[k]) ].
proof.
proc.
while (0 <= i <= 4 /\ out_ptr = o /\ a_ptr = x /\ b_ptr = y /\ mask = W64.zero - c /\
       (c = W64.zero \/ c = W64.one) /\ fits o 32 /\ fits x 32 /\ fits y 32 /\
       apart o x 32 /\ apart o y 32 /\
       (forall j, 0 <= j < i =>
          word Glob.mem o j = if c = W64.one then word m y j else word m x j) /\
       (forall k, ! (W64.to_uint o <= k < W64.to_uint o + 8 * i) => Glob.mem.[k] = m.[k])).
+ auto => /> &hr h0 h4 hc hfo hfx hfy hox hoy hdone hframe hi.
  have hdx : to_uint o + 32 <= to_uint x \/ to_uint x + 32 <= to_uint o by exact hox.
  have hdy : to_uint o + 32 <= to_uint y \/ to_uint y + 32 <= to_uint o by exact hoy.
  have hxa := word_addr x 32 i{hr} hfx h0 _; first smt().
  have hya := word_addr y 32 i{hr} hfy h0 _; first smt().
  have hoa := word_addr o 32 i{hr} hfo h0 _; first smt().
  have hxi : loadW64 Glob.mem{hr} (to_uint (x + W64.of_int (8 * i{hr}))) = word m x i{hr}.
  + by rewrite /word hxa; apply load_frame => k hk; apply hframe; smt().
  have hyi : loadW64 Glob.mem{hr} (to_uint (y + W64.of_int (8 * i{hr}))) = word m y i{hr}.
  + by rewrite /word hya; apply load_frame => k hk; apply hframe; smt().
  rewrite hxi hyi select_neg //.
  split; first smt().
  split.
  + move=> j hj0 hj1; case: (j = i{hr}) => [-> | hne].
    + by rewrite /word store_load64_eq.
    have hoj := word_addr o 32 j hfo hj0 _; first smt().
    have hdj := hdone j _; first smt().
    rewrite -hdj.
    rewrite /word hoj hoa; apply load_frame => k hk.
    by apply store_bytes; smt().
  move=> k hk; rewrite hoa store_bytes; first smt().
  by apply hframe; smt().
auto => /> hc hfo hfx hfy hox hoy; split; first smt().
move=> mem i hstop h0 h4 hdone hframe; split.
+ by move=> j hj0 hj1; apply hdone; smt().
by move=> k hk; apply hframe; smt().
qed.
