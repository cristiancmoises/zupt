(* ZUPT — Memory and word lemmas shared by the Jasmin proofs (EasyCrypt)
 * Copyright (c) 2026 Cristian Cezar Moisés
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *)
(* Shared memory and word facts for the ZUPT Jasmin proofs. *)
require import AllCore IntDiv CoreMap List.
from Jasmin require import JModel_x86.

(* The i-th 64-bit word of a buffer. *)
op word (mem : global_mem_t) (p : W64.t) (i : int) =
  loadW64 mem (W64.to_uint (p + W64.of_int (8 * i))).

(* A buffer of n bytes at p does not wrap around the address space. *)
op fits (p : W64.t) (n : int) = W64.to_uint p + n <= W64.modulus.

(* Two buffers of n bytes do not overlap. *)
op apart (p q : W64.t) (n : int) =
  W64.to_uint p + n <= W64.to_uint q \/ W64.to_uint q + n <= W64.to_uint p.

lemma word_addr (p : W64.t) (n i : int) :
  fits p n => 0 <= i => 8 * i + 8 <= n =>
  W64.to_uint (p + W64.of_int (8 * i)) = W64.to_uint p + 8 * i.
proof.
move=> hfit hi hn.
have hc := W64.to_uint_cmp p.
rewrite W64.to_uintD_small W64.of_uintK; smt(pow2_64 W64.to_uint_cmp).
qed.

(* Loads only depend on the eight bytes they read. *)
lemma load_frame (m1 m2 : global_mem_t) (q : int) :
  (forall k, q <= k < q + 8 => m1.[k] = m2.[k]) =>
  loadW64 m1 q = loadW64 m2 q.
proof.
move=> h; apply W8u8.wordP => i hi.
by rewrite !loadW64_bits8 // /loadW8 h /#.
qed.

lemma store_bytes (m : global_mem_t) (q k : int) (w : W64.t) :
  ! (q <= k < q + 8) => (storeW64 m q w).[k] = m.[k].
proof. by move=> h; rewrite storeW64E /= get_storesE /= /#. qed.

lemma mask_one : W64.zero - W64.one = W64.onew.
proof.
rewrite W64.to_uint_eq /W64.onew W64.of_uintK.
by rewrite W64.to_uintD W64.to_uintN /= /#.
qed.

lemma mask_zero : W64.zero - W64.zero = W64.zero.
proof. by ring. qed.

lemma one_neq_zero : W64.one <> W64.zero.
proof. by rewrite W64.to_uint_eq W64.to_uint1 W64.to_uint0. qed.

(* The masked selection the routines use. *)
lemma select_word (a b c : W64.t) :
  c = W64.zero \/ c = W64.one =>
  a `^` ((a `^` b) `&` (W64.zero - c)) = if c = W64.one then b else a.
proof.
case=> ->.
+ rewrite mask_zero.
  have -> : (a `^` b) `&` W64.zero = W64.zero by apply W64.wordP => i hi; rewrite W64.andwE.
  by rewrite W64.xorw0 (eq_sym W64.zero) one_neq_zero.
by rewrite mask_one W64.andw1_s W64.xorwA W64.xorwK /=.
qed.

lemma select_neg (a b c : W64.t) :
  c = W64.zero \/ c = W64.one =>
  a `^` ((a `^` b) `&` (-c)) = if c = W64.one then b else a.
proof. by move=> hc; rewrite -select_word //; congr; congr; ring. qed.

lemma select_neg_swap (a b c : W64.t) :
  c = W64.zero \/ c = W64.one =>
  b `^` ((a `^` b) `&` (-c)) = if c = W64.one then a else b.
proof. by move=> hc; rewrite (W64.xorwC a b) select_neg. qed.
