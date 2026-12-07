(* ZUPT — Functional correctness of zupt_aes256_blk (EasyCrypt)
 * Copyright (c) 2026 Cristian Cezar Moisés
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *)
require import AllCore IntDiv CoreMap List.
from Jasmin require import JModel_x86.
require import BArray16 BArray32.
require import ZuptAES Zupt_aes_ctr.

lemma even_spec (a t : W128.t) (rc : W8.t) :
  hoare [ M.key_expand_even :
    t0 = a /\ assist = AESKEYGENASSIST t rc ==> res = next_even a t rc ].
proof. by proc; wp; skip => />; rewrite expand_even. qed.

lemma odd_spec (a b : W128.t) :
  hoare [ M.key_expand_odd : t0 = a /\ t1 = b ==> res = next_odd b a ].
proof. by proc; wp; skip => />; rewrite expand_odd. qed.

(* The routine stores AES-256(key, counter block) xor input at out_ptr and
   changes no other memory. *)
lemma aes256_blk_correct (o : W64.t) (d c : BArray16.t) (k : BArray32.t)
    (m : global_mem_t) :
  hoare [ M.zupt_aes256_blk :
    out_ptr = o /\ in_blk = d /\ key = k /\ ctr_blk = c /\ Glob.mem = m
    ==>
    Glob.mem = storeW128 m (W64.to_uint o)
      (aes256 (BArray32.get128d k 0) (BArray32.get128 k 1) (BArray16.get128d c 0)
       `^` BArray16.get128d d 0) ].
proof.
proc.
wp; ecall (even_spec t0 t1 (W8.of_int 64)).
wp; ecall (odd_spec t0 t1).
wp; ecall (even_spec t0 t1 (W8.of_int 32)).
wp; ecall (odd_spec t0 t1).
wp; ecall (even_spec t0 t1 (W8.of_int 16)).
wp; ecall (odd_spec t0 t1).
wp; ecall (even_spec t0 t1 (W8.of_int 8)).
wp; ecall (odd_spec t0 t1).
wp; ecall (even_spec t0 t1 (W8.of_int 4)).
wp; ecall (odd_spec t0 t1).
wp; ecall (even_spec t0 t1 (W8.of_int 2)).
wp; ecall (odd_spec t0 t1).
wp; ecall (even_spec t0 t1 (W8.of_int 1)).
wp; skip => &hr [#] 5!-> /=.
rewrite /aes256 /key14 /key13 /key12 /key11 /key10 /key9 /key8 /key7 /key6 /key5 /key4 /key3 /key2 /=.
by do 13! (move=> ? ->).
qed.
