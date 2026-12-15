# mtkclient-rs · formal verification (Lean 4)

This directory hosts three **mutually independent** Lean 4 subprojects, each machine-checking one mathematical or property model:

| Subproject | Rust module | Proof target | Theorems |
|---|---|---|---|
| `M0Formal/` | `src/planning/m0/` | Frozen axiomatic model of the R9-M0 planner (risk-sensitive SSP) | 27 |
| `udecrypt/` | `src/crypto/fscrypt*`, `src/partition/explorer/ext4`, `src/ops/fsshell` | Cipher-mode constructions and layered composition for offline userdata decryption | 43 |
| `AuthFormal/` | `src/auth/` | Role-based authorization: signal fusion, fail-closed policy and override safety | 28 |

> **Model ↔ interpretation**: what is proved here are theorems about a mathematical model, not the absence of bugs in the Rust implementation.
> Implementation correctness is backed by **822 unit tests + 5 integration tests** on the Rust side; formal verification **checks the model, not the physics**.
> Neither subproject depends on mathlib, and neither contains `sorry` or custom axioms.

## Why `formal/`, not `src/`

This placement follows from three hard constraints, not from convenience:

1. **`src/` is the cargo source tree.** The line-width gate `scripts/check_line_limits.py` scans only `src/**/*.rs`, and the build is driven by cargo. Lean brings its own lake build chain and a pinned `lean-toolchain`; dropping it under `src/` is a semantic mismatch and is easily misread as a compile-time dependency of the Rust crate.
2. **The two are related as model ↔ implementation, not as the same code.** `formal/` sits as a sibling of `src/`, which says "this is a machine-checkable specification annex"; under `docs/` it would read as prose — yet it has a `lakefile.toml` and builds with `lake build`, so it is an engineering artifact, not documentation.
3. **Toolchain and build artifacts are not committed.** The 580 MB toolchain is pinned by version in `lean-toolchain` and fetched on demand via the mirror steps below; `.lake/build` is already excluded in `.gitignore`.

One hard rule: **Rust is the decision procedure, Lean is the declared model**. If the semantic model in `src/planning/m0/` changes, this directory must change with it and the proofs must be re-run; conversely, nothing here constrains the f64 numeric implementation.

## Directory layout

```
mtkclient-rs/
├── src/planning/m0/          Rust implementation (decision procedure: state/primitive/solver/belief/verify)
├── src/crypto/fscrypt*       Rust implementation (gate-2: XTS/CTS/HKDF/IV)
├── src/partition/explorer/   Rust implementation (ext4 extent/dirent reads)
└── formal/                   this project (declared model: machine-checked spec)
    ├── README.md             this file (index)
    ├── lean-toolchain        4.36.0 (shared by both subprojects; elan fetches it on demand)
    ├── M0Formal.lean / lakefile.toml / check_signatures.lean
    ├── M0Formal/             subproject A: R9-M0 planner model (27 theorems)
    │   ├── Capability.lean   L1 capability lattice (9 theorems)
    │   ├── Graph.lean        L2 graph/DP (11 theorems)
    │   └── SSP.lean          L3 algebraic solving (7 theorems)
    ├── AuthFormal/           subproject C: role-based authorization model (28 theorems)
    │   ├── AuthFormal.lean   entry point
    │   └── AuthFormal/
    │       ├── Model.lean    vocabulary, base-level table, required_level, override
    │       ├── Signals.lean  signal order, fusion, determinism, confidence monotonicity
    │       └── Policy.lean   monotone/fail-closed/order/override safety theorems
    └── udecrypt/             subproject B: userdata decryption model (43 theorems)
        ├── UDecrypt.lean     entry point
        ├── README.md         modeling boundaries and per-module notes
        └── UDecrypt/
            ├── Basic.lean    XOR group, inversion of length-prefixed encoding
            ├── Cipher.lean   XTS / CBC-ESSIV / stream / HBSH / CBC-CS3
            ├── IV.lean       IV construction and injectivity for the four flags
            ├── KDF.lean      HKDF contexts, key identifier, context-separation assumption
            ├── Ext4.lean     extent lookup, dirent insert/remove/lookup
            └── Pipeline.lean layered composition and end-to-end recovery
```

## Layer boundaries (strict, matching the R9 spec)

| Layer | Content | Lean treatment |
|---|---|---|
| **L1 order structure** | partial-order closure of capabilities, `apply` only adds bits, strict growth ⇒ DAG, no infinite growth chain | Fully formalized (9 theorems) |
| **L2 graph/DP** | both sides of the core proper-policy lemma, two-BFS contract, exit of the R∩C induced subgraph, dead-state elimination, determinism | Fully formalized (11 theorems) |
| **L3 algebraic solving** | non-zero denominator at the β gate, unique closed form and back-substitution, successors already solved in reverse topological order, goal=∅ degeneracy | Fully formalized (7 theorems) |
| L4 numeric implementation | Beta quantile (Lentz continued fraction + bisection), f64 rounding, EPS comparison | **Not formalized**, taken as axioms |
| L5 physical/empirical | ground truth of `base_rate`, success rate on real devices | **Not formalizable**, declared priors |

## Theorem list (27, all machine-checked)

### L1 capability lattice `M0Formal/Capability.lean`
- `closure_idem` — partial-order closure is idempotent (A2)
- `closure_sup_closed` — closure preserves joins (the **partial-order closure vs raw bit set** correction)
- `apply_ge` / `apply_ge_prod` — apply only adds capability bits (capability monotonicity)
- `grows_iff_not_le_apply` — grows ⇔ not a self-loop (**hard filter on successful self-loops**)
- `grows_strict` — strict growth ⇒ measure strictly increases (DAG premise)
- `meetsGoal_mono` / `meetsGoal_apply` — goal satisfaction is monotone
- `no_infinite_growth` — no infinite strictly increasing chain (solver termination)

### L2 graph/DP `M0Formal/Graph.lean`
- `Path.trans` / `Path.cons_head` — path composition
- `coreach_iff_path` / `path_implies_coreach` — **both sides of the core lemma** (G5, proper-policy iff)
- `Reachability.trivial_goal_start_coreach` — goal-always-true degeneracy (AS1)
- `Reachability.solvable_iff_start_coreach` — ∅∈C ⇔ solvable (AS2)
- `Reachability.exit_in_domain` — the R∩C induced subgraph has an exit (AS3, three-direction exit proof)
- `Reachability.dead_successors` — successors of dead states are dead (R\C elimination)
- `Reachability.determinism` — same input, same result (AS4)
- `RetryModel.pMin_ne_zero` / `RetryModel.path_expectation_bound` — structural premises of the expected step count (|Cap|/P_MIN skeleton)

### L3 algebraic solving `M0Formal/SSP.lean`
- `bellman_closed_form_unique` — W=α+βW ⇒ W=α/(1−β) (closed-form uniqueness)
- `closed_form_back_substitute` — (1−β)·α/(1−β)=α (closed-form back-substitution)
- `beta_lt_one_denominator_ne_zero` / `beta_gate_denominator` — β<1 ⇒ non-zero denominator (G3)
- `alpha_nonneg_of_nonneg` — α is non-negative
- `reverse_topo_successor_before` — successors are solved first in reverse topological order
- `empty_goal_value` — goal=∅ value degeneracy (AS1)

## Theorem-by-theorem mapping to Rust

| Lean theorem | Rust location | Assertion/axiom |
|---|---|---|
| `closure_idem`, `closure_sup_closed` | `m0/state.rs::closure` | A2 |
| `apply_ge`, `apply_ge_prod`, `grows_strict` | `m0/state.rs::grows_by`, `solver.rs::topo_layers` | A-pure |
| `grows_iff_not_le_apply` | `m0/primitive.rs` successful self-loop filter | A-pure |
| `coreach_iff_path`, `Path.trans` | `m0/solver.rs::reachability` | G5 core lemma |
| `exit_in_domain`, `dead_successors` | `m0/solver.rs` R∩C induced-subgraph edge pruning | AS3 |
| `determinism` | `m0/solver.rs` two-BFS | AS4 |
| `bellman_closed_form_unique`, `closed_form_back_substitute` | `m0/solver.rs::solve` α/(1−β) | β gate |
| `beta_*_denominator` | `m0/primitive.rs::passes_beta_gate`, EPS | G3 |
| `reverse_topo_successor_before` | `m0/solver.rs::topo_layers` | reverse topological |
| `trivial_goal_start_coreach`, `empty_goal_value` | `m0/solver.rs` goal=∅ | AS1 |

G1/G2/G4 (registry structure, injection sources) are Rust implementation assertions and stay **out of Lean**.

## Toolchain installation (China mirrors, reproducible)

Direct GitHub access is often unavailable in mainland China; the `gh-proxy.com` proxy works. This sandbox provisioned the toolchain through exactly that route:

```sh
# 1) download the Lean 4.36.0 Linux toolchain (~580 MB)
curl -L --retry 2 -o lean-4.36.0-linux.tar.zst \
  "https://gh-proxy.com/https://github.com/leanprover/lean4/releases/download/v4.36.0/lean-4.36.0-linux.tar.zst"

# 2) when the system has no zstd and the apt sources are flaky, stream-extract via pip's zstandard
pip3 install zstandard
mkdir -p /workspace/lean4-toolchain/install
python3 -c "
import zstandard as zstd, tarfile, io
d = zstd.ZstdDecompressor()
with open('lean-4.36.0-linux.tar.zst','rb') as f, d.stream_reader(f) as r:
    with tarfile.open(fileobj=io.BufferedReader(r), mode='r|') as t:
        while True:
            m = t.next()
            if m is None: break
            t.extract(m, '/workspace/lean4-toolchain/install')
"
```

You can also install [elan](https://github.com/leanprover/elan) and enter this directory; `lean-toolchain` then triggers the download of the matching version.

## Build and verification

Each subproject builds independently with `lake build`:

```sh
export PATH=/workspace/lean4-toolchain/install/lean-4.36.0-linux/bin:$PATH
cd /workspace/mtkclient-rs/formal
lake build                    # M0Formal: Build completed successfully (10 jobs)
cd udecrypt && lake build     # UDecrypt: Build completed successfully (16 jobs)
```

Per-theorem signature check for M0 (after a from-scratch build):

```sh
cd formal
LEAN_PATH=.lake/build/lib/lean lean check_signatures.lean   # #check all 27 theorems
```

Axiom verification for udecrypt is documented in `formal/udecrypt/README.md` (`#print axioms` reports standard axioms only).

## Honest limits

- **No mathlib**: the standard library lacks `linarith`/`ring`/`field_simp`, so every proof is done with native Rat equality theorems plus equality-term rewriting; this actually makes the proofs more transparent (each step is machine-checkable).
- The **geometric-series summation** for probabilistic retry is left to a mathematics library; this project formalizes its **structural premises** (path existence, R/C two-BFS, the monotone skeleton of the expected bound) and does not hard-code numeric values.
- The formalization only proves that "**the declared feasible region admits a proper policy**"; it does not prove physical feasibility or success on real devices. `base_rate` is a declared prior and stays an assumption inside Lean — the red line does not disappear because of formalization.
