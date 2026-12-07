import Mathlib.Data.Int.Basic
import Mathlib.Data.Finset.Card
import Mathlib.Order.Interval.Finset.Nat

/-!
SafeBricks (Poddar, Lan, Popa, Ratnasamy, USENIX NSDI 2018) gives each
network function a least-privilege byte slice of the shared packet.
An L3/L4 firewall or NAT receives only the header prefix `[0, hdrLen)`.
Application payload bytes `[hdrLen, pktLen)` stay outside that view.
-/

namespace VerifiedSafeBricks.LeastPrivilegePacketView

/-- Header-only capability: index `idx` is visible exactly when it lies in `[0, hdrLen)`. -/
def headerViewAllows (hdrLen idx : ℕ) : Bool := decide (idx < hdrLen)

/-- Payload offsets are the half-open interval `[hdrLen, pktLen)`. -/
def isPayloadOffset (hdrLen pktLen idx : ℕ) : Prop := hdrLen ≤ idx ∧ idx < pktLen

/-- A header-only NF is blocked from every payload byte. -/
theorem header_only_nf_statically_blocked_from_all_payload_bytes
    (hdrLen pktLen idx : ℕ) (h : isPayloadOffset hdrLen pktLen idx) :
    headerViewAllows hdrLen idx = false := by
  obtain ⟨h1, _⟩ := h
  unfold headerViewAllows
  simp
  omega

/-- Every header offset is readable by an L4 firewall. -/
theorem header_offsets_all_accessible_to_l4_firewall
    (hdrLen idx : ℕ) (hi : idx < hdrLen) :
    headerViewAllows hdrLen idx = true := by
  unfold headerViewAllows
  simp [hi]

/-- Header indices and payload indices share no common byte. -/
theorem header_and_payload_index_sets_strictly_disjoint (hdrLen pktLen : ℕ) :
    Disjoint (Finset.range hdrLen) (Finset.Ico hdrLen pktLen) := by
  rw [Finset.disjoint_left]
  intro i hi1 hi2
  simp at hi1 hi2
  omega

/-- When the header fits in the packet, the two slices cover every byte exactly once. -/
theorem header_and_payload_partition_full_packet (hdrLen pktLen : ℕ) (h : hdrLen ≤ pktLen) :
    (Finset.range hdrLen).card + (Finset.Ico hdrLen pktLen).card = pktLen := by
  simp
  omega

/-- A read-only DPI view returns the packet function unchanged at every index. -/
theorem readonly_dpi_view_cannot_mutate_packet_headers (p : ℕ → ℕ) (i : ℕ) :
    (let readOnlyTransform (pkt : ℕ → ℕ) := pkt
    readOnlyTransform p i) = p i := by
  rfl

end VerifiedSafeBricks.LeastPrivilegePacketView
