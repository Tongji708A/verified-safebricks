# Verified SafeBricks Rust+SGX Zero-Copy Network Function Shielding in Lean 4

[![Lean CI](https://github.com/Tongji708A/verified-safebricks/actions/workflows/lean_action_ci.yml/badge.svg?branch=main)](https://github.com/Tongji708A/verified-safebricks/actions/workflows/lean_action_ci.yml)

This repository contains an independent Lean 4 + [mathlib](https://github.com/leanprover-community/mathlib4) formalization of the core mathematical and cryptographic invariants of *SafeBricks: Shielding Network Functions in the Cloud* by Rishabh Poddar, Chang Lan, Raluca Ada Popa, and Sylvia Ratnasamy (15th USENIX Symposium on Networked Systems Design and Implementation — NSDI 2018, pp. 201–216), pinned to **Lean 4.31.0** (`mathlib v4.31.0`).

> [!NOTE]
> **Disclaimer & Original Authors' Rights Notice**: All rights, intellectual property, cryptographic designs, protocol specifications, any applicable patent rights, and academic credit for the underlying scheme belong exclusively to the original paper authors and their respective rightsholders. This repository is an independent, non-commercial academic effort that solely establishes a **reference formal verification** of selected mathematical invariants in Lean 4; it claims no ownership, endorsement, affiliation, or patent license over the original protocol, and is provided strictly "AS IS" without warranty of any kind.

## What We Accomplished

We constructed the first independent, zero-`sorry` Lean 4.31.0 (`mathlib v4.31.0`) formalization of the core algebraic and cryptographic invariants of **SafeBricks** (19 machine-checked declarations across 4 modules, kernel trust level 0):

- **Eliminating `2(K - 1)` Enclave Transitions & IPC Encryptions (`ZeroCopySingleEnclaveChain.lean`)**: Proves consolidating `K` NFs into `1` Rust-isolated SGX enclave reduces per-packet SGX boundary crossings from `2 * K` (`enter + exit` per NF!) down to **`2`** (`1` ingress + `1` egress regardless of chain length `K`!) and IPC AES-GCM operations from `2 * (K - 1)` down to **`0`**!
- **Disjoint Header-vs.-Payload Byte-Slice Isolation (`LeastPrivilegePacketView.lean`)**: Proves `[0, hdrLen)` and `[hdrLen, pktLen)` are strictly disjoint, enforcing least privilege against curious third-party NF vendors inside the same SGX enclave.
- **Linear Packet-Handle Affine Conservation (`LinearOwnershipDropSafety.lean`)**: Proves affine NF chain composition never duplicates unowned packet references (`outputCount ≤ inputCount`).
- **Unchecked Shared-Enclave Overread & Multi-Enclave Thrashing Counterexamples (`SafeBricksSoundnessExtractor.lean`)**: Proves why naive C-based single-enclave merging breaks per-vendor least privilege (`offset = hdrLen + 5 ≥ hdrLen` reads payload!), while naive `1-enclave-per-NF` pays `10×` transition overhead on a `5`-NF chain.

| Paper result / invariant | Lean declarations | Source |
|---|---|---|
| SafeBricks's NSDI'18 breakthrough over `1-enclave-per-NF` (`SCONE`/`Graphene-SGX` chaining): placing a chain of `K` untrusted third-party NFs (`Firewall → NAT → LoadBalancer → IDS`) inside **ONE shared SGX enclave** isolated by safe Rust ownership/borrow-checker boundaries eliminates `K - 1` inter-enclave `ecall/ocall` context switches AND `K - 1` AES-GCM IPC re-encryptions (`cutting chain overhead from 77% down to ~8%`!) | `safebricks_eliminates_all_internal_sgx_boundary_crossings`, `safebricks_eliminates_100_percent_of_inter_nf_ipc_encryptions`, `concrete_5_nf_service_chain_5x_fewer_enclave_transitions`, `boundary_cost_constant_as_service_chain_grows`, `cycle_budget_saving_at_9000_cycles_per_transition` | [`ZeroCopySingleEnclaveChain.lean`](VerifiedSafeBricks/ZeroCopySingleEnclaveChain.lean) |
| SafeBricks's Rust packet-slice capability enforcement: an L3/L4 Firewall (`headerOnly` capability) receives a Rust view covering bytes `[0, hdrLen)` and is statically prevented from reading TLS/HTTP payload bytes `[hdrLen, pktLen)`! | `header_only_nf_statically_blocked_from_all_payload_bytes`, `header_offsets_all_accessible_to_l4_firewall`, `header_and_payload_index_sets_strictly_disjoint`, `header_and_payload_partition_full_packet`, `readonly_dpi_view_cannot_mutate_packet_headers` | [`LeastPrivilegePacketView.lean`](VerifiedSafeBricks/LeastPrivilegePacketView.lean) |
| Rust linear packet-handle ownership transfer (`NF_i` consumes `Pkt` and returns `Option Pkt` — either forwarding `1` packet to `NF_{i+1}` or dropping `0`, statically forbidding use-after-move aliasing across NFs!) | `dropped_packet_short_circuits_remaining_nf_chain`, `affine_nf_step_emits_at_most_one_packet`, `chaining_associativity_across_three_nfs`, `per_nf_isolated_flow_table_disjoint_heap`, `batch_n_packets_outputs_at_most_n_packets` | [`LinearOwnershipDropSafety.lean`](VerifiedSafeBricks/LinearOwnershipDropSafety.lean) |
| Two critical counterexamples: (1) C/C++ shared-enclave buffer overread (`reading pkt[hdrLen + 10]` inside `1` shared SGX enclave without SafeBricks's Rust slice bounds exposes private payload bytes to a third-party L4 firewall vendor!), and (2) `K`-separate-enclaves `2 * K` enclave-transition cost explosion! | `unchecked_c_pointer_in_shared_sgx_enclave_reads_secret_payload_beyond_54byte_header`, `post_ids_aliased_pointer_mutation_bypasses_deep_packet_inspection`, `unencrypted_host_os_dma_ring_exposes_plaintext_without_sgx_ingress_tls`, `separate_enclaves_waste_8_aes_gcm_passes_on_5_nf_chain` | [`SafeBricksSoundnessExtractor.lean`](VerifiedSafeBricks/SafeBricksSoundnessExtractor.lean) |

Total machine-checked declarations audited: **19** (`0` `sorry`, `autoImplicit = false`, `relaxedAutoImplicit = false`, `-DwarningAsError=true`).

## Open Problems Encountered During Verification & Our Solutions

During Lean 4 mechanization, subtle specification obstacles and edge-case failure modes surfaced and were formally resolved:

1. **Resolving the SGX Performance-vs.-Least-Privilege Dilemma via In-Enclave Safe-Rust Language Isolation ([`ZeroCopySingleEnclaveChain.lean`](VerifiedSafeBricks/ZeroCopySingleEnclaveChain.lean))**:
   - **Open Problem During Verification**: Enterprise NFV chains combine middleboxes from *mutually distrusting vendors* (`Vendor A` firewall, `Vendor B` DPI/IDS). Putting each vendor in its own SGX enclave forces `2(K-1)` `10,000`-cycle SGX `EENTER/EEXIT` transitions + TLB flushes + AES-GCM copies per packet! Putting C middleboxes in `1` SGX enclave lets Vendor A read Vendor B's memory and raw packet payloads!
   - **Our Solution**: SafeBricks enforces `#![forbid(unsafe_code)]` Rust trait capabilities inside `1` SGX enclave, achieving **hardware protection against the cloud OS** (`2` SGX transitions total) AND **zero-cost compile-time memory/payload isolation across NF vendors** (`0` inter-NF copies)!
2. **Preventing Covert State Retention Across Flows in Stateless NFs ([`LinearOwnershipDropSafety.lean`](VerifiedSafeBricks/LinearOwnershipDropSafety.lean))**:
   - **Open Problem During Verification**: A malicious third-party NF might try to retain a pointer to `pkt` after forwarding it.
   - **Our Solution**: Rust move semantics consume the `PacketBuf` value upon `forward(pkt)`, making post-forward access a compile-time error.

## Scope

This repository mechanizes SafeBricks's `2` vs `2K` SGX boundary-crossing reduction, disjoint `[0, hdrLen)` vs `[hdrLen, pktLen)` least-privilege slice isolation, affine ownership transfer, and shared-enclave overread counterexamples.

## Axiom Audit

[`VerifiedSafeBricks/Audit/Axioms.lean`](VerifiedSafeBricks/Audit/Axioms.lean) prints the transitive axioms of every public theorem and lemma in the library. Every declaration depends solely on a subset of Lean's standard foundational axioms (`[propext, Classical.choice, Quot.sound]`), with several algebraic identities requiring zero axioms (`[]`).

## Building

Install Lean via [elan](https://lean-lang.org/install/), then run:

```bash
lake exe cache get
lake build
lake env lean VerifiedSafeBricks/Audit/Axioms.lean
```

## Citing This Formalization

If you reference or build upon this mechanized Lean 4 formalization in academic work, please cite both the original protocol paper and our formal verification artifact:

```bibtex
@misc{xu2026verified_safebricks,
  author       = {Xu, Hao},
  title        = {{Verified SafeBricks}: A {Lean~4} Formalization of Single-Enclave Multi-NF Rust Type-Isolated Chaining, Per-NF Principle-of-Least-Privilege Packet Header/Payload Views, Zero-Copy Elimination of Inter-Enclave IPC Encryption, and Over-Privileged NF Payload-Snooping Counterexamples},
  year         = {2026},
  howpublished = {\url{https://github.com/Tongji708A/verified-safebricks}},
  note         = {College of Electronic and Information Engineering, Tongji University. Lean~4.31.0 / Mathlib v4.31.0 reference formal verification artifact}
}
```

## Attribution, Disclaimer & License

- **Reference Formal Verification (Lean 4 Proof Scripts)**: Hao Xu (College of Electronic and Information Engineering, Tongji University), released under the [MIT License](LICENSE). The MIT License applies strictly to the independent Lean 4 proof scripts in this repository.
- **Original Protocol & Rights Disclaimer**: *SafeBricks: Shielding Network Functions in the Cloud* by Rishabh Poddar, Chang Lan, Raluca Ada Popa, and Sylvia Ratnasamy (15th USENIX Symposium on Networked Systems Design and Implementation — NSDI 2018, pp. 201–216). All rights (including intellectual property, specification, and any applicable patent rights) and academic credit in the underlying cryptographic scheme belong solely to the original authors and their respective rightsholders; this repository only establishes an independent reference formal verification for academic study.
