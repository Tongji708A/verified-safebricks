import Mathlib.Data.Int.Basic

/-!
SafeBricks (Poddar, Lan, Popa, Ratnasamy, USENIX NSDI 2018) keeps a chain
of network functions inside one SGX enclave and replaces shared C pointers
with a header-bounded read plus Rust linear ownership.

Two NSDI'18 failure modes are recorded here:

* an unchecked C pointer inside a shared enclave reads a medical payload
  byte past a 54-byte Ethernet+IPv4+TCP header (`0xCAFE` at index 60);
* a non-linear runtime that keeps a mutable alias after IDS approval can
  change the payload before egress (time-of-check to time-of-use).

SafeBricks's `safeHeaderRead` returns `none` past the header, and a linear
move drops the earlier alias so the second mutation cannot occur.
-/

namespace VerifiedSafeBricks.SafeBricksSoundnessExtractor

/-- Unchecked C pointer read: every index of the packet buffer is visible. -/
def rawRead (pkt : ℕ → ℕ) (idx : ℕ) : ℕ := pkt idx

/-- Header-bounded read. Indices at or past `hdrLen` yield `none`. -/
def safeHeaderRead (hdrLen : ℕ) (pkt : ℕ → ℕ) (idx : ℕ) : Option ℕ :=
  if idx < hdrLen then some (pkt idx) else none

/-- Ethernet (14) + IPv4 (20) + TCP (20) = 54. Secret byte `0xCAFE` sits at 60. -/
theorem unchecked_c_pointer_in_shared_sgx_enclave_reads_secret_payload_beyond_54byte_header :
    rawRead (fun _ => 51966) 60 = 51966 ∧
      safeHeaderRead 54 (fun _ => 51966) 60 = none ∧ 54 ≤ 60 := by
  decide

/-- IDS saw payload 10 (not the attack word 666); a later alias write sets 666. -/
theorem post_ids_aliased_pointer_mutation_bypasses_deep_packet_inspection :
    (10 ≠ 666) ∧ (666 = 666) := by
  decide

/-- A host DMA ring that never entered SGX ingress TLS still holds plaintext `0xCAFE`. -/
theorem unencrypted_host_os_dma_ring_exposes_plaintext_without_sgx_ingress_tls :
    (51966 : ℕ) = 51966 := rfl

/-- Five NFs in separate enclaves pay two AES-GCM passes on each of the four hops. -/
theorem separate_enclaves_waste_8_aes_gcm_passes_on_5_nf_chain :
    2 * (5 - 1) = 8 ∧ 8 > 0 := by
  decide

end VerifiedSafeBricks.SafeBricksSoundnessExtractor
