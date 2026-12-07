(* ZUPT — Functional correctness of the X25519 ladder swaps (EasyCrypt)
 * Copyright (c) 2026 Cristian Cezar Moisés
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *)
require import AllCore IntDiv CoreMap List.
from Jasmin require import JModel_x86.
require import ZuptMem Zupt_x25519_fe.

(* With cond 1 the 5-limb elements at a and b are exchanged, with cond 0
   they are unchanged; no other byte changes. *)
lemma zupt_fe51_cswap_correct (pa pb c : W64.t) (m : global_mem_t) :
  hoare [ M.zupt_fe51_cswap :
    a_ptr = pa /\ b_ptr = pb /\ cond = c /\ Glob.mem = m /\
    (c = W64.zero \/ c = W64.one) /\ fits pa 40 /\ fits pb 40 /\ apart pa pb 40
    ==>
    (forall i, 0 <= i < 5 =>
       word Glob.mem pa i = (if c = W64.one then word m pb i else word m pa i) /\
       word Glob.mem pb i = (if c = W64.one then word m pa i else word m pb i)) /\
    (forall k, ! (W64.to_uint pa <= k < W64.to_uint pa + 40) =>
               ! (W64.to_uint pb <= k < W64.to_uint pb + 40) => Glob.mem.[k] = m.[k]) ].
proof.
proc.
while (0 <= i <= 5 /\ a_ptr = pa /\ b_ptr = pb /\ mask = W64.zero - c /\
       (c = W64.zero \/ c = W64.one) /\ fits pa 40 /\ fits pb 40 /\ apart pa pb 40 /\
       (forall j, 0 <= j < i =>
          word Glob.mem pa j = (if c = W64.one then word m pb j else word m pa j) /\
          word Glob.mem pb j = (if c = W64.one then word m pa j else word m pb j)) /\
       (forall k, ! (W64.to_uint pa <= k < W64.to_uint pa + 8 * i) =>
                  ! (W64.to_uint pb <= k < W64.to_uint pb + 8 * i) => Glob.mem.[k] = m.[k])).
+ auto => /> &hr h0 hn hc hfa hfb hab hdone hframe hi.
  have hd : to_uint pa + 40 <= to_uint pb \/ to_uint pb + 40 <= to_uint pa by exact hab.
  have haa := word_addr pa 40 i{hr} hfa h0 _; first smt().
  have hba := word_addr pb 40 i{hr} hfb h0 _; first smt().
  have hai : loadW64 Glob.mem{hr} (to_uint (pa + W64.of_int (8 * i{hr}))) = word m pa i{hr}.
  + by rewrite /word haa; apply load_frame => k hk; apply hframe; smt().
  have hbi : loadW64 Glob.mem{hr} (to_uint (pb + W64.of_int (8 * i{hr}))) = word m pb i{hr}.
  + by rewrite /word hba; apply load_frame => k hk; apply hframe; smt().
  rewrite hai hbi select_neg // select_neg_swap //.
  split; first smt().
  split.
  + move=> j hj0 hj1; case: (j = i{hr}) => [-> | hne].
    + split.
      + rewrite /word haa hba store_load64_neq; first smt().
        by rewrite store_load64_eq.
      by rewrite /word hba store_load64_eq.
    have [hdja hdjb] := hdone j _; first smt().
    have hja := word_addr pa 40 j hfa hj0 _; first smt().
    have hjb := word_addr pb 40 j hfb hj0 _; first smt().
    split.
    + rewrite -hdja /word hja haa hba.
      by rewrite store_load64_neq 1:/# store_load64_neq 1:/#.
    rewrite -hdjb /word hjb haa hba.
    by rewrite store_load64_neq 1:/# store_load64_neq 1:/#.
  move=> k hka hkb; rewrite haa hba !store_bytes; 1,2: smt().
  by apply hframe; smt().
auto => /> hc hfa hfb hab; split; first smt().
move=> mem i hstop h0 hn hdone hframe; split.
+ by move=> j hj0 hj1; apply hdone; smt().
by move=> k hka hkb; apply hframe; smt().
qed.

(* With cond 1 the 4-limb elements at a and b are exchanged, with cond 0
   they are unchanged; no other byte changes. *)
lemma zupt_fe_cswap_correct (pa pb c : W64.t) (m : global_mem_t) :
  hoare [ M.zupt_fe_cswap :
    a_ptr = pa /\ b_ptr = pb /\ cond = c /\ Glob.mem = m /\
    (c = W64.zero \/ c = W64.one) /\ fits pa 32 /\ fits pb 32 /\ apart pa pb 32
    ==>
    (forall i, 0 <= i < 4 =>
       word Glob.mem pa i = (if c = W64.one then word m pb i else word m pa i) /\
       word Glob.mem pb i = (if c = W64.one then word m pa i else word m pb i)) /\
    (forall k, ! (W64.to_uint pa <= k < W64.to_uint pa + 32) =>
               ! (W64.to_uint pb <= k < W64.to_uint pb + 32) => Glob.mem.[k] = m.[k]) ].
proof.
proc.
while (0 <= i <= 4 /\ a_ptr = pa /\ b_ptr = pb /\ mask = W64.zero - c /\
       (c = W64.zero \/ c = W64.one) /\ fits pa 32 /\ fits pb 32 /\ apart pa pb 32 /\
       (forall j, 0 <= j < i =>
          word Glob.mem pa j = (if c = W64.one then word m pb j else word m pa j) /\
          word Glob.mem pb j = (if c = W64.one then word m pa j else word m pb j)) /\
       (forall k, ! (W64.to_uint pa <= k < W64.to_uint pa + 8 * i) =>
                  ! (W64.to_uint pb <= k < W64.to_uint pb + 8 * i) => Glob.mem.[k] = m.[k])).
+ auto => /> &hr h0 hn hc hfa hfb hab hdone hframe hi.
  have hd : to_uint pa + 32 <= to_uint pb \/ to_uint pb + 32 <= to_uint pa by exact hab.
  have haa := word_addr pa 32 i{hr} hfa h0 _; first smt().
  have hba := word_addr pb 32 i{hr} hfb h0 _; first smt().
  have hai : loadW64 Glob.mem{hr} (to_uint (pa + W64.of_int (8 * i{hr}))) = word m pa i{hr}.
  + by rewrite /word haa; apply load_frame => k hk; apply hframe; smt().
  have hbi : loadW64 Glob.mem{hr} (to_uint (pb + W64.of_int (8 * i{hr}))) = word m pb i{hr}.
  + by rewrite /word hba; apply load_frame => k hk; apply hframe; smt().
  rewrite hai hbi select_neg // select_neg_swap //.
  split; first smt().
  split.
  + move=> j hj0 hj1; case: (j = i{hr}) => [-> | hne].
    + split.
      + rewrite /word haa hba store_load64_neq; first smt().
        by rewrite store_load64_eq.
      by rewrite /word hba store_load64_eq.
    have [hdja hdjb] := hdone j _; first smt().
    have hja := word_addr pa 32 j hfa hj0 _; first smt().
    have hjb := word_addr pb 32 j hfb hj0 _; first smt().
    split.
    + rewrite -hdja /word hja haa hba.
      by rewrite store_load64_neq 1:/# store_load64_neq 1:/#.
    rewrite -hdjb /word hjb haa hba.
    by rewrite store_load64_neq 1:/# store_load64_neq 1:/#.
  move=> k hka hkb; rewrite haa hba !store_bytes; 1,2: smt().
  by apply hframe; smt().
auto => /> hc hfa hfb hab; split; first smt().
move=> mem i hstop h0 hn hdone hframe; split.
+ by move=> j hj0 hj1; apply hdone; smt().
by move=> k hka hkb; apply hframe; smt().
qed.
