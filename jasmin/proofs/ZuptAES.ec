(* ZUPT — AES-256 specification (FIPS 197) for the Jasmin AES proofs (EasyCrypt)
 * Copyright (c) 2026 Cristian Cezar Moisés
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *)
(* AES-256 specification and lane lemmas for the ZUPT Jasmin AES proofs.
   SubBytes and MixColumns are the eclib AES operators; ShiftRows and the
   round structure follow FIPS 197. *)
require import AllCore IntDiv CoreMap List.
from Jasmin require import JModel_x86.

op prefix (t : W128.t) : W128.t =
  W4u32.pack4 [(t \bits32 0);
               (t \bits32 0) `^` (t \bits32 1);
               (t \bits32 0) `^` (t \bits32 1) `^` (t \bits32 2);
               (t \bits32 0) `^` (t \bits32 1) `^` (t \bits32 2) `^` (t \bits32 3)].

op splat (x : W32.t) : W128.t = W4u32.pack4 [x; x; x; x].

op rcon_word (rc : W8.t) : W32.t = W4u8.pack4 [rc; W8.zero; W8.zero; W8.zero].

(* FIPS 197 AES-256 key expansion (Nk = 8) produces w[i] = w[i-8] xor temp,
   where temp is SubWord(RotWord(w[i-1])) xor Rcon when i mod 8 = 0,
   SubWord(w[i-1]) when i mod 8 = 4, and w[i-1] otherwise. Grouped four
   words at a time this is: *)
op next_even (older newer : W128.t) (rc : W8.t) : W128.t =
  prefix older `^` splat (RotWord (SubWord (newer \bits32 3)) `^` (rcon_word rc)).

op next_odd (older newer : W128.t) : W128.t =
  prefix older `^` splat (SubWord (newer \bits32 3)).

(* The round keys k2..k14 of the AES-256 key schedule. *)
op key2 (k0 k1 : W128.t) = next_even k0 k1 (W8.of_int 1).
op key3 (k0 k1 : W128.t) = next_odd k1 (key2 k0 k1).
op key4 (k0 k1 : W128.t) = next_even (key2 k0 k1) (key3 k0 k1) (W8.of_int 2).
op key5 (k0 k1 : W128.t) = next_odd (key3 k0 k1) (key4 k0 k1).
op key6 (k0 k1 : W128.t) = next_even (key4 k0 k1) (key5 k0 k1) (W8.of_int 4).
op key7 (k0 k1 : W128.t) = next_odd (key5 k0 k1) (key6 k0 k1).
op key8 (k0 k1 : W128.t) = next_even (key6 k0 k1) (key7 k0 k1) (W8.of_int 8).
op key9 (k0 k1 : W128.t) = next_odd (key7 k0 k1) (key8 k0 k1).
op key10 (k0 k1 : W128.t) = next_even (key8 k0 k1) (key9 k0 k1) (W8.of_int 16).
op key11 (k0 k1 : W128.t) = next_odd (key9 k0 k1) (key10 k0 k1).
op key12 (k0 k1 : W128.t) = next_even (key10 k0 k1) (key11 k0 k1) (W8.of_int 32).
op key13 (k0 k1 : W128.t) = next_odd (key11 k0 k1) (key12 k0 k1).
op key14 (k0 k1 : W128.t) = next_even (key12 k0 k1) (key13 k0 k1) (W8.of_int 64).

(* AES-256 encryption of block b under the key halves k0 (bytes 0..15) and
   k1 (bytes 16..31): AddRoundKey, 13 full rounds and a final round. *)
op aes256 (k0 k1 b : W128.t) : W128.t =
  AESENCLAST (AESENC (AESENC (AESENC (AESENC (AESENC (AESENC (AESENC (AESENC (AESENC (AESENC (AESENC (AESENC (AESENC (b `^` k0) k1) (key2 k0 k1)) (key3 k0 k1)) (key4 k0 k1)) (key5 k0 k1)) (key6 k0 k1)) (key7 k0 k1)) (key8 k0 k1)) (key9 k0 k1)) (key10 k0 k1)) (key11 k0 k1)) (key12 k0 k1)) (key13 k0 k1)) (key14 k0 k1).

(* ---------------------------------------------------------------------- *)
lemma shift4_bits (t : W128.t) j : 0 <= j < 4 =>
  VPSLLDQ_128 t (W8.of_int 4) \bits32 j = if j = 0 then W32.zero else t \bits32 (j - 1).
proof.
move=> hj; rewrite /VPSLLDQ_128 /=.
have -> : min 4 16 = 4 by smt().
apply W32.wordP => k hk; rewrite W4u32.bits32iE // W128.shlwE /=.
case: (j = 0) => [-> /= | hj0].
+ by rewrite W128.get_out 1:/#.
by rewrite W4u32.bits32iE 1:/#; smt().
qed.

lemma shift4_0 (t : W128.t) : VPSLLDQ_128 t (W8.of_int 4) \bits32 0 = W32.zero.
proof. by rewrite shift4_bits. qed.
lemma shift4_1 (t : W128.t) : VPSLLDQ_128 t (W8.of_int 4) \bits32 1 = t \bits32 0.
proof. by rewrite shift4_bits. qed.
lemma shift4_2 (t : W128.t) : VPSLLDQ_128 t (W8.of_int 4) \bits32 2 = t \bits32 1.
proof. by rewrite shift4_bits. qed.
lemma shift4_3 (t : W128.t) : VPSLLDQ_128 t (W8.of_int 4) \bits32 3 = t \bits32 2.
proof. by rewrite shift4_bits. qed.

lemma prefix_xor (t : W128.t) :
  (t `^` VPSLLDQ_128 t (W8.of_int 4)) `^`
  VPSLLDQ_128 (t `^` VPSLLDQ_128 t (W8.of_int 4)) (W8.of_int 4) `^`
  VPSLLDQ_128 ((t `^` VPSLLDQ_128 t (W8.of_int 4)) `^`
               VPSLLDQ_128 (t `^` VPSLLDQ_128 t (W8.of_int 4)) (W8.of_int 4)) (W8.of_int 4)
  = prefix t.
proof.
apply W4u32.wordP => j hj.
have : j = 0 \/ j = 1 \/ j = 2 \/ j = 3 by smt().
case=> [|[|[|]]] -> /=;
  rewrite /prefix W4u32.pack4bE // W4u32.Pack.get_of_list //=;
  do 4! (rewrite ?shift4_0 ?shift4_1 ?shift4_2 ?shift4_3 /=);
  by try (apply W32.wordP => b hb; rewrite ?W32.xorwE /=; smt()).
qed.

lemma splat_ff (a : W128.t) : VPSHUFD_128 a (W8.of_int 255) = splat (a \bits32 3).
proof.
apply W4u32.wordP => j hj; rewrite /VPSHUFD_128 /splat /=.
have : j = 0 \/ j = 1 \/ j = 2 \/ j = 3 by smt().
by case=> [|[|[|]]] -> /=; rewrite /VPSHUFD_128_B.
qed.

lemma splat_aa (a : W128.t) : VPSHUFD_128 a (W8.of_int 170) = splat (a \bits32 2).
proof.
apply W4u32.wordP => j hj; rewrite /VPSHUFD_128 /splat /=.
have : j = 0 \/ j = 1 \/ j = 2 \/ j = 3 by smt().
by case=> [|[|[|]]] -> /=; rewrite /VPSHUFD_128_B.
qed.

lemma keygen3 (t : W128.t) (rc : W8.t) :
  AESKEYGENASSIST t rc \bits32 3 = RotWord (SubWord (t \bits32 3)) `^` rcon_word rc.
proof. by rewrite AESKEYGENASSISTE /=. qed.

lemma keygen2 (t : W128.t) (rc : W8.t) :
  AESKEYGENASSIST t rc \bits32 2 = SubWord (t \bits32 3).
proof. by rewrite AESKEYGENASSISTE /=. qed.

(* One even and one odd step of the AES-NI key expansion in the Jasmin code. *)
lemma expand_even (t0 t1 : W128.t) (rc : W8.t) :
  (t0 `^` VPSLLDQ_128 t0 (W8.of_int 4)) `^`
  VPSLLDQ_128 (t0 `^` VPSLLDQ_128 t0 (W8.of_int 4)) (W8.of_int 4) `^`
  VPSLLDQ_128 ((t0 `^` VPSLLDQ_128 t0 (W8.of_int 4)) `^`
               VPSLLDQ_128 (t0 `^` VPSLLDQ_128 t0 (W8.of_int 4)) (W8.of_int 4)) (W8.of_int 4)
  `^` VPSHUFD_128 (AESKEYGENASSIST t1 rc) (W8.of_int 255)
  = next_even t0 t1 rc.
proof. by rewrite prefix_xor splat_ff keygen3. qed.

lemma expand_odd (t0 t1 : W128.t) :
  (t1 `^` VPSLLDQ_128 t1 (W8.of_int 4)) `^`
  VPSLLDQ_128 (t1 `^` VPSLLDQ_128 t1 (W8.of_int 4)) (W8.of_int 4) `^`
  VPSLLDQ_128 ((t1 `^` VPSLLDQ_128 t1 (W8.of_int 4)) `^`
               VPSLLDQ_128 (t1 `^` VPSLLDQ_128 t1 (W8.of_int 4)) (W8.of_int 4)) (W8.of_int 4)
  `^` VPSHUFD_128 (AESKEYGENASSIST t0 (W8.of_int 0)) (W8.of_int 170)
  = next_odd t1 t0.
proof. by rewrite prefix_xor splat_aa keygen2. qed.
