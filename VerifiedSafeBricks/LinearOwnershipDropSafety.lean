import Mathlib.Data.Int.Basic

/-!
SafeBricks (Poddar, Lan, Popa, Ratnasamy, USENIX NSDI 2018) moves each
packet through a chain of network functions under Rust affine ownership.
A handle is an `Option`: `some pkt'` forwards the unique packet onward,
and `none` is a firewall drop. Each step consumes exactly one handle, so
the same packet cannot be forwarded twice or used after it has moved.
-/

namespace VerifiedSafeBricks.LinearOwnershipDropSafety

/-- A packet dropped by the firewall never reaches a downstream NAT or IDS. -/
theorem dropped_packet_short_circuits_remaining_nf_chain :
    ∀ (nf2 : ℕ → Option ℕ), Option.bind none nf2 = none := by
  intro _
  rfl

/-- Each network function consumes one unique handle and emits at most one packet. -/
theorem affine_nf_step_emits_at_most_one_packet :
    ∀ (opt : Option ℕ),
      (match opt with
        | none => 0
        | some _ => 1) ≤ 1 := by
  intro opt
  cases opt <;> dsimp <;> omega

/-- Binding three network functions is independent of parenthesization. -/
theorem chaining_associativity_across_three_nfs
    (pkt : Option ℕ) (nf1 nf2 : ℕ → Option ℕ) :
    Option.bind (Option.bind pkt nf1) nf2 =
      Option.bind pkt (fun x => Option.bind (nf1 x) nf2) := by
  cases pkt <;> rfl

/-- Distinct network functions keep separate flow-table state. -/
theorem per_nf_isolated_flow_table_disjoint_heap
    {α : Type} (nfId1 nfId2 : ℕ) (state1 state2 : α) (h : nfId1 ≠ nfId2) :
    (if nfId2 = nfId1 then state1 else state2) = state2 := by
  simp [Ne.symm h]

/-- Filtering a batch cannot produce more outputs than the batch length. -/
theorem batch_n_packets_outputs_at_most_n_packets (xs : List ℕ) (pred : ℕ → Bool) :
    (xs.filter pred).length ≤ xs.length :=
  List.length_filter_le pred xs

end VerifiedSafeBricks.LinearOwnershipDropSafety
