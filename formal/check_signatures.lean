-- Per-item signature check: run after lake build
--   LEAN_PATH=.lake/build/lib/lean lean check_signatures.lean
-- All 27 theorems should appear in the #check output with no errors.
-- The AuthFormal subproject registers its own theorems separately in
-- AuthFormal/check_signatures.lean (build it with `cd AuthFormal && lake build`).
import M0Formal

-- L1 capability lattice (9)
#check M0Formal.CapModel.closure_idem
#check M0Formal.CapModel.closure_sup_closed
#check M0Formal.CapModel.apply_ge
#check M0Formal.CapModel.apply_ge_prod
#check M0Formal.CapModel.grows_iff_not_le_apply
#check M0Formal.CapModel.grows_strict
#check M0Formal.CapModel.meetsGoal_mono
#check M0Formal.CapModel.meetsGoal_apply
#check M0Formal.CapModel.no_infinite_growth

-- L2 graph/DP (11)
#check M0Formal.Path.trans
#check M0Formal.Path.cons_head
#check M0Formal.coreach_iff_path
#check M0Formal.path_implies_coreach
#check M0Formal.Reachability.trivial_goal_start_coreach
#check M0Formal.Reachability.solvable_iff_start_coreach
#check M0Formal.Reachability.exit_in_domain
#check M0Formal.Reachability.dead_successors
#check M0Formal.Reachability.determinism
#check M0Formal.RetryModel.pMin_ne_zero
#check M0Formal.RetryModel.path_expectation_bound

-- L3 algebraic solving (7)
#check M0Formal.bellman_closed_form_unique
#check M0Formal.closed_form_back_substitute
#check M0Formal.beta_lt_one_denominator_ne_zero
#check M0Formal.beta_gate_denominator
#check M0Formal.alpha_nonneg_of_nonneg
#check M0Formal.reverse_topo_successor_before
#check M0Formal.empty_goal_value
