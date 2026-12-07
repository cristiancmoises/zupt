(* ZUPT — Functional correctness of zupt_aes256_ctr4 (EasyCrypt)
 * Copyright (c) 2026 Cristian Cezar Moisés
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *)
require import AllCore IntDiv CoreMap List.
from Jasmin require import JModel_x86.
require import BArray16 BArray240.
require import ZuptMem ZuptAES Zupt_aes_ctr4.

(* ------------------------------------------------------------------ *)
(* Round keys as the routine stores them, and the round loop.          *)
op KS (k0 k1 : W128.t) : BArray240.t =
  BArray240.set128 (BArray240.set128 (BArray240.set128 (BArray240.set128 (BArray240.set128 (BArray240.set128 (BArray240.set128 (BArray240.set128 (BArray240.set128 (BArray240.set128 (BArray240.set128 (BArray240.set128 (BArray240.set128 (BArray240.set128 (BArray240.set128 witness 0 k0) 1 k1) 2 (key2 k0 k1)) 3 (key3 k0 k1)) 4 (key4 k0 k1)) 5 (key5 k0 k1)) 6 (key6 k0 k1)) 7 (key7 k0 k1)) 8 (key8 k0 k1)) 9 (key9 k0 k1)) 10 (key10 k0 k1)) 11 (key11 k0 k1)) 12 (key12 k0 k1)) 13 (key13 k0 k1)) 14 (key14 k0 k1).

lemma KS0 (k0 k1 : W128.t) : BArray240.get128d (KS k0 k1) 0 = k0.
proof. by rewrite (_ : 0 = 16 * 0) // /KS !BArray240.get_set128E. qed.
lemma KS1 (k0 k1 : W128.t) : BArray240.get128d (KS k0 k1) 16 = k1.
proof. by rewrite (_ : 16 = 16 * 1) // /KS !BArray240.get_set128E. qed.
lemma KS2 (k0 k1 : W128.t) : BArray240.get128d (KS k0 k1) 32 = (key2 k0 k1).
proof. by rewrite (_ : 32 = 16 * 2) // /KS !BArray240.get_set128E. qed.
lemma KS3 (k0 k1 : W128.t) : BArray240.get128d (KS k0 k1) 48 = (key3 k0 k1).
proof. by rewrite (_ : 48 = 16 * 3) // /KS !BArray240.get_set128E. qed.
lemma KS4 (k0 k1 : W128.t) : BArray240.get128d (KS k0 k1) 64 = (key4 k0 k1).
proof. by rewrite (_ : 64 = 16 * 4) // /KS !BArray240.get_set128E. qed.
lemma KS5 (k0 k1 : W128.t) : BArray240.get128d (KS k0 k1) 80 = (key5 k0 k1).
proof. by rewrite (_ : 80 = 16 * 5) // /KS !BArray240.get_set128E. qed.
lemma KS6 (k0 k1 : W128.t) : BArray240.get128d (KS k0 k1) 96 = (key6 k0 k1).
proof. by rewrite (_ : 96 = 16 * 6) // /KS !BArray240.get_set128E. qed.
lemma KS7 (k0 k1 : W128.t) : BArray240.get128d (KS k0 k1) 112 = (key7 k0 k1).
proof. by rewrite (_ : 112 = 16 * 7) // /KS !BArray240.get_set128E. qed.
lemma KS8 (k0 k1 : W128.t) : BArray240.get128d (KS k0 k1) 128 = (key8 k0 k1).
proof. by rewrite (_ : 128 = 16 * 8) // /KS !BArray240.get_set128E. qed.
lemma KS9 (k0 k1 : W128.t) : BArray240.get128d (KS k0 k1) 144 = (key9 k0 k1).
proof. by rewrite (_ : 144 = 16 * 9) // /KS !BArray240.get_set128E. qed.
lemma KS10 (k0 k1 : W128.t) : BArray240.get128d (KS k0 k1) 160 = (key10 k0 k1).
proof. by rewrite (_ : 160 = 16 * 10) // /KS !BArray240.get_set128E. qed.
lemma KS11 (k0 k1 : W128.t) : BArray240.get128d (KS k0 k1) 176 = (key11 k0 k1).
proof. by rewrite (_ : 176 = 16 * 11) // /KS !BArray240.get_set128E. qed.
lemma KS12 (k0 k1 : W128.t) : BArray240.get128d (KS k0 k1) 192 = (key12 k0 k1).
proof. by rewrite (_ : 192 = 16 * 12) // /KS !BArray240.get_set128E. qed.
lemma KS13 (k0 k1 : W128.t) : BArray240.get128d (KS k0 k1) 208 = (key13 k0 k1).
proof. by rewrite (_ : 208 = 16 * 13) // /KS !BArray240.get_set128E. qed.
lemma KS14 (k0 k1 : W128.t) : BArray240.get128d (KS k0 k1) 224 = (key14 k0 k1).
proof. by rewrite (_ : 224 = 16 * 14) // /KS !BArray240.get_set128E. qed.

op encr (ks : int -> W128.t) (b : W128.t) (r : int) : W128.t =
  iteri (r - 1) (fun i x => AESENC x (ks (i + 1))) b.

lemma encr1 ks b : encr ks b 1 = b.
proof. by rewrite /encr iteri0. qed.

lemma encrS ks b r : 1 <= r => encr ks b (r + 1) = AESENC (encr ks b r) (ks r).
proof.
by move=> h; rewrite /encr /= (iteriS_rw r) 1:/#.
qed.

lemma aes_encr (k0 k1 b : W128.t) :
  AESENCLAST (encr (BArray240.get128 (KS k0 k1)) (b `^` BArray240.get128 (KS k0 k1) 0) 14)
             (BArray240.get128 (KS k0 k1) 14) = aes256 k0 k1 b.
proof.
rewrite /encr /=.
do 13! (rewrite iteriS_rw //=).
by rewrite iteri0 // KS0 KS1 KS2 KS3 KS4 KS5 KS6 KS7 KS8 KS9 KS10 KS11 KS12 KS13 KS14 /aes256.
qed.

(* ------------------------------------------------------------------ *)
(* Counter blocks: the first eight bytes come from the caller, the last *)
(* eight hold a 64-bit big-endian block counter.                        *)
op cblk (hi x : W64.t) : BArray16.t =
  BArray16.set64 (BArray16.set64 witness 0 hi) 1 (BSWAP_64 x).

op ctrb (hi x : W64.t) : W128.t = BArray16.get128d (cblk hi x) 0.

lemma cblk_next (hi x y : W64.t) : BArray16.set64 (cblk hi x) 1 (BSWAP_64 y) = cblk hi y.
proof.
rewrite /cblk; apply/BArray16.tP => k hk.
by rewrite !BArray16.get8_set64dE /#.
qed.

(* ------------------------------------------------------------------ *)
(* Memory.                                                             *)
lemma load128_frame (m1 m2 : global_mem_t) (q : int) :
  (forall k, q <= k < q + 16 => m1.[k] = m2.[k]) =>
  loadW128 m1 q = loadW128 m2 q.
proof.
move=> h; apply W16u8.wordP => i hi.
by rewrite !loadW128_bits8 // /loadW8 h /#.
qed.

lemma store128_bytes (m : global_mem_t) (q k : int) (w : W128.t) :
  ! (q <= k < q + 16) => (storeW128 m q w).[k] = m.[k].
proof. by move=> h; rewrite storeW128E /= get_storesE /= /#. qed.

lemma addr16 (p : W64.t) (n j : int) :
  fits p (16 * n) => 0 <= j < n =>
  W64.to_uint (p + W64.of_int (16 * j)) = W64.to_uint p + 16 * j.
proof.
move=> hf hj; have hc := W64.to_uint_cmp p.
rewrite W64.to_uintD_small W64.of_uintK; smt(pow2_64).
qed.

lemma ptr_step (p : W64.t) (a b : int) :
  p + W64.of_int a + W64.of_int b = p + W64.of_int (a + b).
proof. by rewrite W64.of_intD; ring. qed.

lemma dec_by (x : W64.t) (d : int) :
  0 <= d <= W64.to_uint x => W64.to_uint (x - W64.of_int d) = W64.to_uint x - d.
proof.
move=> hd; have hc := W64.to_uint_cmp x.
rewrite W64.to_uintB ?W64.uleE W64.of_uintK; smt(pow2_64).
qed.

(* Input and output are the same buffer or do not overlap; neither wraps. *)
op ok_io (i o : W64.t) (n : int) =
  (i = o \/ apart i o (16 * n)) /\ fits o (16 * n) /\ fits i (16 * n).

(* The output memory: block j is stored at o + 16 j and is the AES-256
   keystream for counter value v + j xor the original input block j. *)
op ctr_mem (m : global_mem_t) (k0 k1 : W128.t) (hi v i o : W64.t) (n : int) =
  iteri n (fun j mm => storeW128 mm (W64.to_uint (o + W64.of_int (16 * j)))
     (aes256 k0 k1 (ctrb hi (v + W64.of_int j)) `^`
      loadW128 m (W64.to_uint (i + W64.of_int (16 * j))))) m.

lemma ctr_mem0 m k0 k1 hi v i o : ctr_mem m k0 k1 hi v i o 0 = m.
proof. by rewrite /ctr_mem iteri0. qed.

lemma ctr_memS m k0 k1 hi v i o j : 0 <= j =>
  ctr_mem m k0 k1 hi v i o (j + 1) =
  storeW128 (ctr_mem m k0 k1 hi v i o j) (W64.to_uint (o + W64.of_int (16 * j)))
    (aes256 k0 k1 (ctrb hi (v + W64.of_int j)) `^`
     loadW128 m (W64.to_uint (i + W64.of_int (16 * j)))).
proof. by move=> hj; rewrite /ctr_mem iteriS. qed.

lemma load_ctr_mem m k0 k1 hi v i o n j' :
  ok_io i o n => 0 <= j' < n =>
  forall j, j <= j' =>
  loadW128 (ctr_mem m k0 k1 hi v i o j) (W64.to_uint (i + W64.of_int (16 * j'))) =
  loadW128 m (W64.to_uint (i + W64.of_int (16 * j'))).
proof.
move=> [hio [hfo hfi]] hj'; elim/natind => [j hj0 hj | j hj0 ih hj].
+ by rewrite /ctr_mem iteri0.
rewrite ctr_memS // -ih 1:/#.
apply load128_frame => k hk; apply store128_bytes.
rewrite (addr16 o n j) 1,2:/#.
move: hk; rewrite (addr16 i n j') 1,2:/#.
move: hio; rewrite /apart; smt().
qed.

lemma ctr_mem4 m k0 k1 hi v i o j : 0 <= j =>
  ctr_mem m k0 k1 hi v i o (j + 4) =
  storeW128 (storeW128 (storeW128 (storeW128 (ctr_mem m k0 k1 hi v i o j)
     (W64.to_uint (o + W64.of_int (16 * j)))
     (aes256 k0 k1 (ctrb hi (v + W64.of_int j)) `^`
      loadW128 m (W64.to_uint (i + W64.of_int (16 * j)))))
     (W64.to_uint (o + W64.of_int (16 * (j + 1))))
     (aes256 k0 k1 (ctrb hi (v + W64.of_int (j + 1))) `^`
      loadW128 m (W64.to_uint (i + W64.of_int (16 * (j + 1))))))
     (W64.to_uint (o + W64.of_int (16 * (j + 2))))
     (aes256 k0 k1 (ctrb hi (v + W64.of_int (j + 2))) `^`
      loadW128 m (W64.to_uint (i + W64.of_int (16 * (j + 2))))))
     (W64.to_uint (o + W64.of_int (16 * (j + 3))))
     (aes256 k0 k1 (ctrb hi (v + W64.of_int (j + 3))) `^`
      loadW128 m (W64.to_uint (i + W64.of_int (16 * (j + 3))))).
proof.
move=> hj.
rewrite (_ : j + 4 = j + 3 + 1) 1:/# ctr_memS 1:/#.
rewrite (_ : j + 3 = j + 2 + 1) 1:/# ctr_memS 1:/#.
rewrite (_ : j + 2 = j + 1 + 1) 1:/# ctr_memS 1:/#.
by rewrite ctr_memS.
qed.

lemma bswapK (x : W64.t) : BSWAP_64 (BSWAP_64 x) = x.
proof. by apply bswap64K. qed.

lemma cblk_next8 (hi x y : W64.t) :
  BArray16.set64d (cblk hi x) 8 (BSWAP_64 y) = cblk hi y.
proof. exact (cblk_next hi x y). qed.

lemma dec_one (x : W64.t) : x <> W64.zero => W64.to_uint (x - W64.one) = W64.to_uint x - 1.
proof.
move=> hx; have hc := W64.to_uint_cmp x.
have h0 : W64.to_uint x <> 0 by move: hx; apply: contra => h; apply W64.to_uint_eq.
by rewrite -(dec_by x 1) 1:/#.
qed.

lemma ptr_one (p : W64.t) (a : int) : p + W64.of_int a + W64.one = p + W64.of_int (a + 1).
proof. by rewrite W64.of_intD; ring. qed.

(* ------------------------------------------------------------------ *)
lemma ctr4_even_spec (a t : W128.t) (rc : W8.t) :
  hoare [ M.ctr4_key_expand_even :
    t0 = a /\ assist = AESKEYGENASSIST t rc ==> res = next_even a t rc ].
proof. by proc; wp; skip => />; rewrite expand_even. qed.

lemma ctr4_odd_spec (a b : W128.t) :
  hoare [ M.ctr4_key_expand_odd : t0 = a /\ t1 = b ==> res = next_odd b a ].
proof. by proc; wp; skip => />; rewrite expand_odd. qed.

op key_lo (m : global_mem_t) (kp : W64.t) = loadW128 m (W64.to_uint kp).
op key_hi (m : global_mem_t) (kp : W64.t) = loadW128 m (W64.to_uint (kp + W64.of_int 16)).
op ctr_hi (m : global_mem_t) (cp : W64.t) = loadW64 m (W64.to_uint cp).
op ctr_val (m : global_mem_t) (cp : W64.t) =
  BSWAP_64 (loadW64 m (W64.to_uint (cp + W64.of_int 8))).

(* For nb blocks at in_ptr, the routine writes AES-256-CTR output at
   out_ptr, using the 32-byte key at key_ptr and the counter block at
   ctr_ptr, then stores the counter advanced by nb at ctr_ptr. With nb = 0
   memory is unchanged. *)
lemma ctr4_correct (o i kp cp nb : W64.t) (m : global_mem_t) :
  ok_io i o (W64.to_uint nb) =>
  hoare [ M.zupt_aes256_ctr4 :
    out_ptr = o /\ in_ptr = i /\ key_ptr = kp /\ ctr_ptr = cp /\ nblocks = nb /\
    Glob.mem = m
    ==>
    Glob.mem = if nb = W64.zero then m else
      storeW128 (ctr_mem m (key_lo m kp) (key_hi m kp) (ctr_hi m cp) (ctr_val m cp) i o (W64.to_uint nb))
        (W64.to_uint cp) (ctrb (ctr_hi m cp) ((ctr_val m cp) + nb)) ].
proof.
move=> hok; proc; sp; if; last by skip => />.
seq 42 : (ctr_ptr = cp /\ roundkeys = KS (key_lo m kp) (key_hi m kp) /\ nblocks = nb /\ nb <> W64.zero /\
     in_ptr = i /\ out_ptr = o /\ counter_value = (ctr_val m cp) /\
     counter = cblk (ctr_hi m cp) counter_value /\ Glob.mem = m).
+ wp.
  wp; ecall (ctr4_even_spec t0 t1 (W8.of_int 64)).
  wp; ecall (ctr4_odd_spec t0 t1).
  wp; ecall (ctr4_even_spec t0 t1 (W8.of_int 32)).
  wp; ecall (ctr4_odd_spec t0 t1).
  wp; ecall (ctr4_even_spec t0 t1 (W8.of_int 16)).
  wp; ecall (ctr4_odd_spec t0 t1).
  wp; ecall (ctr4_even_spec t0 t1 (W8.of_int 8)).
  wp; ecall (ctr4_odd_spec t0 t1).
  wp; ecall (ctr4_even_spec t0 t1 (W8.of_int 4)).
  wp; ecall (ctr4_odd_spec t0 t1).
  wp; ecall (ctr4_even_spec t0 t1 (W8.of_int 2)).
  wp; ecall (ctr4_odd_spec t0 t1).
  wp; ecall (ctr4_even_spec t0 t1 (W8.of_int 1)).
  wp; skip => &hr /= [#] 8!-> hnz.
  rewrite /KS /key_lo /key_hi /ctr_hi /ctr_val /key14 /key13 /key12 /key11 /key10 /key9 /key8 /key7 /key6 /key5 /key4 /key3 /key2 /=.
  do 13! (move=> ? ->).
  by rewrite /cblk /= bswapK.
seq 1 : (ctr_ptr = cp /\ roundkeys = KS (key_lo m kp) (key_hi m kp) /\
     W64.to_uint nblocks <= W64.to_uint nb /\
     in_ptr = i + W64.of_int (16 * (W64.to_uint nb - W64.to_uint nblocks)) /\
     out_ptr = o + W64.of_int (16 * (W64.to_uint nb - W64.to_uint nblocks)) /\
     counter_value = (ctr_val m cp) + W64.of_int (W64.to_uint nb - W64.to_uint nblocks) /\
     counter = cblk (ctr_hi m cp) counter_value /\
     Glob.mem = ctr_mem m (key_lo m kp) (key_hi m kp) (ctr_hi m cp) (ctr_val m cp) i o (W64.to_uint nb - W64.to_uint nblocks) /\ nb <> W64.zero).
+ while (ctr_ptr = cp /\ roundkeys = KS (key_lo m kp) (key_hi m kp) /\
     W64.to_uint nblocks <= W64.to_uint nb /\
     in_ptr = i + W64.of_int (16 * (W64.to_uint nb - W64.to_uint nblocks)) /\
     out_ptr = o + W64.of_int (16 * (W64.to_uint nb - W64.to_uint nblocks)) /\
     counter_value = (ctr_val m cp) + W64.of_int (W64.to_uint nb - W64.to_uint nblocks) /\
     counter = cblk (ctr_hi m cp) counter_value /\
     Glob.mem = ctr_mem m (key_lo m kp) (key_hi m kp) (ctr_hi m cp) (ctr_val m cp) i o (W64.to_uint nb - W64.to_uint nblocks) /\ nb <> W64.zero).
  + wp.
    while (1 <= round <= 14 /\
      b0 = encr (BArray240.get128 roundkeys) (ctrb (ctr_hi m cp) ((ctr_val m cp) + W64.of_int (W64.to_uint nb - W64.to_uint nblocks)) `^` BArray240.get128 roundkeys 0) round /\
      b1 = encr (BArray240.get128 roundkeys) (ctrb (ctr_hi m cp) ((ctr_val m cp) + W64.of_int ((W64.to_uint nb - W64.to_uint nblocks) + 1)) `^` BArray240.get128 roundkeys 0) round /\
      b2 = encr (BArray240.get128 roundkeys) (ctrb (ctr_hi m cp) ((ctr_val m cp) + W64.of_int ((W64.to_uint nb - W64.to_uint nblocks) + 2)) `^` BArray240.get128 roundkeys 0) round /\
      b3 = encr (BArray240.get128 roundkeys) (ctrb (ctr_hi m cp) ((ctr_val m cp) + W64.of_int ((W64.to_uint nb - W64.to_uint nblocks) + 3)) `^` BArray240.get128 roundkeys 0) round).
    + wp; skip => &hr [#] h1 h2 -> -> -> -> hlt /=.
      by split; [smt() | rewrite !encrS].
    wp; skip => &hr [#] -> -> hle -> -> -> -> -> hnz hc /=.
    have hcmp := W64.to_uint_cmp nblocks{hr}.
    have h4 : 4 <= W64.to_uint nblocks{hr}.
    + by move: hc; rewrite W64.uleE W64.of_uintK /=.
    rewrite (dec_by _ 4) 1:/#.
    have -> : W64.to_uint nb - (W64.to_uint nblocks{hr} - 4) = (W64.to_uint nb - W64.to_uint nblocks{hr}) + 4 by ring.
    split; first by rewrite !cblk_next8 !encr1 /ctrb.
    move=> c0 c1 c2 c3 r hr14 [#] h1 h2 -> -> -> ->.
    have -> : r = 14 by smt().
    rewrite !cblk_next8 ctr_mem4 1:/#.
    rewrite (_ : 16 * (W64.to_uint nb - W64.to_uint nblocks{hr}) + 16 = 16 * ((W64.to_uint nb - W64.to_uint nblocks{hr}) + 1)) 1:/#.
    rewrite (_ : 16 * (W64.to_uint nb - W64.to_uint nblocks{hr}) + 32 = 16 * ((W64.to_uint nb - W64.to_uint nblocks{hr}) + 2)) 1:/#.
    rewrite (_ : 16 * (W64.to_uint nb - W64.to_uint nblocks{hr}) + 48 = 16 * ((W64.to_uint nb - W64.to_uint nblocks{hr}) + 3)) 1:/#.
    have /= -> := aes_encr (key_lo m kp) (key_hi m kp) (ctrb (ctr_hi m cp) ((ctr_val m cp) + W64.of_int (W64.to_uint nb - W64.to_uint nblocks{hr}))).
    have /= -> := aes_encr (key_lo m kp) (key_hi m kp) (ctrb (ctr_hi m cp) ((ctr_val m cp) + W64.of_int ((W64.to_uint nb - W64.to_uint nblocks{hr}) + 1))).
    have /= -> := aes_encr (key_lo m kp) (key_hi m kp) (ctrb (ctr_hi m cp) ((ctr_val m cp) + W64.of_int ((W64.to_uint nb - W64.to_uint nblocks{hr}) + 2))).
    have /= -> := aes_encr (key_lo m kp) (key_hi m kp) (ctrb (ctr_hi m cp) ((ctr_val m cp) + W64.of_int ((W64.to_uint nb - W64.to_uint nblocks{hr}) + 3))).
    rewrite (load_ctr_mem m _ _ _ _ i o (W64.to_uint nb) (W64.to_uint nb - W64.to_uint nblocks{hr}) hok _ (W64.to_uint nb - W64.to_uint nblocks{hr})) 1,2:/#.
    rewrite (load_ctr_mem m _ _ _ _ i o (W64.to_uint nb) ((W64.to_uint nb - W64.to_uint nblocks{hr}) + 1) hok _ (W64.to_uint nb - W64.to_uint nblocks{hr})) 1,2:/#.
    rewrite (load_ctr_mem m _ _ _ _ i o (W64.to_uint nb) ((W64.to_uint nb - W64.to_uint nblocks{hr}) + 2) hok _ (W64.to_uint nb - W64.to_uint nblocks{hr})) 1,2:/#.
    rewrite (load_ctr_mem m _ _ _ _ i o (W64.to_uint nb) ((W64.to_uint nb - W64.to_uint nblocks{hr}) + 3) hok _ (W64.to_uint nb - W64.to_uint nblocks{hr})) 1,2:/#.
    smt().
  skip => &hr [#] -> -> -> hnz -> -> -> -> ->.
  by rewrite (_ : W64.to_uint nb - W64.to_uint nb = 0) 1:/# /= ctr_mem0.
seq 1 : ((ctr_ptr = cp /\ roundkeys = KS (key_lo m kp) (key_hi m kp) /\
     W64.to_uint nblocks <= W64.to_uint nb /\
     in_ptr = i + W64.of_int (16 * (W64.to_uint nb - W64.to_uint nblocks)) /\
     out_ptr = o + W64.of_int (16 * (W64.to_uint nb - W64.to_uint nblocks)) /\
     counter_value = (ctr_val m cp) + W64.of_int (W64.to_uint nb - W64.to_uint nblocks) /\
     counter = cblk (ctr_hi m cp) counter_value /\
     Glob.mem = ctr_mem m (key_lo m kp) (key_hi m kp) (ctr_hi m cp) (ctr_val m cp) i o (W64.to_uint nb - W64.to_uint nblocks) /\ nb <> W64.zero) /\ nblocks = W64.zero).
+ while (ctr_ptr = cp /\ roundkeys = KS (key_lo m kp) (key_hi m kp) /\
     W64.to_uint nblocks <= W64.to_uint nb /\
     in_ptr = i + W64.of_int (16 * (W64.to_uint nb - W64.to_uint nblocks)) /\
     out_ptr = o + W64.of_int (16 * (W64.to_uint nb - W64.to_uint nblocks)) /\
     counter_value = (ctr_val m cp) + W64.of_int (W64.to_uint nb - W64.to_uint nblocks) /\
     counter = cblk (ctr_hi m cp) counter_value /\
     Glob.mem = ctr_mem m (key_lo m kp) (key_hi m kp) (ctr_hi m cp) (ctr_val m cp) i o (W64.to_uint nb - W64.to_uint nblocks) /\ nb <> W64.zero).
  + wp.
    while (1 <= round <= 14 /\
      b0 = encr (BArray240.get128 roundkeys)
             (ctrb (ctr_hi m cp) ((ctr_val m cp) + W64.of_int (W64.to_uint nb - W64.to_uint nblocks)) `^` BArray240.get128 roundkeys 0) round).
    + wp; skip => &hr [#] h1 h2 -> hlt /=.
      by split; [smt() | rewrite encrS].
    wp; skip => &hr [#] -> -> hle -> -> -> -> -> hnz hc /=.
    have hcmp := W64.to_uint_cmp nblocks{hr}.
    have hpos : W64.to_uint nblocks{hr} <> 0.
    + by move: hc; apply: contra => h; apply W64.to_uint_eq.
    rewrite (dec_one _ hc); split; first by rewrite encr1 /ctrb.
    move=> b r hr14 [#] h1 h2 ->.
    have -> : r = 14 by smt().
    have -> : W64.to_uint nb - (W64.to_uint nblocks{hr} - 1) = (W64.to_uint nb - W64.to_uint nblocks{hr}) + 1 by ring.
    rewrite cblk_next8 ctr_memS 1:/#.
    have /= -> := aes_encr (key_lo m kp) (key_hi m kp)
      (ctrb (ctr_hi m cp) (ctr_val m cp + W64.of_int (W64.to_uint nb - W64.to_uint nblocks{hr}))).
    rewrite (load_ctr_mem m _ _ _ _ i o (W64.to_uint nb) (W64.to_uint nb - W64.to_uint nblocks{hr}) hok _ (W64.to_uint nb - W64.to_uint nblocks{hr})) 1,2:/#.
    smt().
  by skip => &hr [#] *; smt().
wp; skip => &hr [#] -> _ _ _ _ -> -> -> hnz ->.
by rewrite hnz /= /ctrb.
qed.
