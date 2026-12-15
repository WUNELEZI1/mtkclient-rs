-- Per-item signature check for the AuthFormal subproject: run after lake build
--   cd AuthFormal && lake build
--   LEAN_PATH=.lake/build/lib/lean lean check_signatures.lean
-- All 28 theorems should appear in the #check output with no errors.
import AuthFormal

-- Signal semilattice + fusion (21)
#check AuthFormal.mergeStrength_idem
#check AuthFormal.mergeStrength_comm
#check AuthFormal.mergeStrength_assoc
#check AuthFormal.mem_allRoles
#check AuthFormal.allRoles_nodup
#check AuthFormal.presentCount_perm
#check AuthFormal.presentCount_eq_zero_of_role_ne
#check AuthFormal.presentCount_pos_of_mem
#check AuthFormal.exists_signal_of_presentCount_pos
#check AuthFormal.topRoles_perm
#check AuthFormal.overrideRoles_perm
#check AuthFormal.countAtAux_perm
#check AuthFormal.countAt_perm
#check AuthFormal.classify_perm
#check AuthFormal.classify_append_comm
#check AuthFormal.classify_of_perm
#check AuthFormal.mem_topRoles_iff
#check AuthFormal.mem_overrideRoles_iff
#check AuthFormal.overrideRoles_cons_length_le_one
#check AuthFormal.classify_cons_high
#check AuthFormal.confidence_mono_add_strong

-- Policy safety invariants (7)
#check AuthFormal.required_antitone_conf
#check AuthFormal.fail_closed_unknown_role
#check AuthFormal.fail_closed_unknown_conf
#check AuthFormal.required_mono_chain
#check AuthFormal.override_no_downgrade
#check AuthFormal.required_peek_floor
#check AuthFormal.required_poke_critical
