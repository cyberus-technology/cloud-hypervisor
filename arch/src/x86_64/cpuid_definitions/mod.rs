// Copyright © 2025 Cyberus Technology GmbH
//
// SPDX-License-Identifier: Apache-2.0
//

use crate::x86_64::CpuidReg;

pub mod intel;
#[cfg(feature = "kvm")]
pub mod kvm;

pub use crate::x86_64::cpu_profile::cpuid_adjustments::CpuidParameters as Parameters;

/// Describes a policy for how the corresponding CPUID data should be considered when building
/// a CPU profile.
///
/// This enum is mostly intended for the CPU profile generation tool, but it's debug representation
/// might also appear in logs if/when CPUID compatibility checks fail at runtime.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum ProfilePolicy {
    /// Store the corresponding data when building the CPU profile.
    ///
    /// When the CPU profile gets utilized the corresponding data will be set into the modified
    /// CPUID instruction(s).
    Inherit,
    /// Ignore the corresponding data when building the CPU profile.
    ///
    /// When the CPU profile gets utilized the corresponding data will then instead get
    /// extracted from the host.
    ///
    /// This variant is typically set for data that has no effect on migration compatibility,
    /// but there may be some exceptions such as data which is necessary to run the VM at all,
    /// but must coincide with whatever is on the host.
    Passthrough,
    /// Set the following hardcoded value in the CPU profile.
    ///
    /// This variant is typically used for features/values that don't work well with live migration (even when using the exact same physical CPU model).
    Static(u32),
}

/// A description of a range of bits in a register populated by the CPUID instruction with specific parameters.
#[derive(Clone, Copy, Debug)]
pub struct ValueDefinition {
    /// A short name for the value obtainable through CPUID
    pub short: &'static str,
    /// A description of the value obtainable through CPUID
    pub description: &'static str,
    /// The range of bits in the output register corresponding to this feature or value.
    ///
    /// This is not a `RangeInclusive<u8>` because that type does unfortunately not implement `Copy`.
    pub bits_range: (u8, u8),
    /// The policy corresponding to this value when building CPU profiles.
    pub policy: ProfilePolicy,
}

/// Describes values within a register populated by the CPUID instruction with specific parameters.
pub struct ValueDefinitions(&'static [ValueDefinition]);
impl ValueDefinitions {
    /// Constructor permitting at most 32 entries.
    const fn new(cpuid_descriptions: &'static [ValueDefinition]) -> Self {
        // Note that this function is only called within this module, at compile time, hence it is fine to have some
        // additional sanity checks such as the following assert.
        assert!(cpuid_descriptions.len() <= 32);
        // Each bit may belong to at most one definition, otherwise one
        // definition silently overrides another.
        let mut i = 0;
        while i < cpuid_descriptions.len() {
            let (start, end) = cpuid_descriptions[i].bits_range;
            assert!(start <= end && end < 32);
            let mut j = i + 1;
            while j < cpuid_descriptions.len() {
                let (other_start, other_end) = cpuid_descriptions[j].bits_range;
                assert!(end < other_start || other_end < start);
                j += 1;
            }
            i += 1;
        }
        Self(cpuid_descriptions)
    }
    /// Converts this into a slice representation. This is the only way to read values of this type.
    pub const fn as_slice(&self) -> &'static [ValueDefinition] {
        self.0
    }

    /// Lookup the [`ValueDefinition`] whose bits range contains the given `BIT`.
    pub const fn find_bit<const BIT: u8>(&self) -> Option<&ValueDefinition> {
        let mut idx = 0;
        let len = self.0.len();
        while idx < len {
            let def = &self.0[idx];
            let start = def.bits_range.0;
            let end = def.bits_range.1;
            if (start <= BIT) & (end >= BIT) {
                return Some(def);
            }
            idx += 1;
        }
        None
    }
}

/// Describes multiple CPUID outputs.
///
/// Each wrapped [`ValueDefinitions`] corresponds to the given [`Parameters`] in the same tuple.
///
pub struct CpuidDefinitions<const NUM_PARAMETERS: usize>(
    [(Parameters, ValueDefinitions); NUM_PARAMETERS],
);

impl<const NUM_PARAMETERS: usize> CpuidDefinitions<NUM_PARAMETERS> {
    /// Constructor rejecting definitions of the same register with overlapping sub-leaves, of
    /// which only the first one would be used.
    const fn new(definitions: [(Parameters, ValueDefinitions); NUM_PARAMETERS]) -> Self {
        let mut i = 0;
        while i < NUM_PARAMETERS {
            let a = &definitions[i].0;
            let mut j = i + 1;
            while j < NUM_PARAMETERS {
                let b = &definitions[j].0;
                let same_register = a.leaf == b.leaf && (a.register as u8) == (b.register as u8);
                let overlapping_sub_leaves = *a.sub_leaf.start() <= *b.sub_leaf.end()
                    && *b.sub_leaf.start() <= *a.sub_leaf.end();
                assert!(!(same_register && overlapping_sub_leaves));
                j += 1;
            }
            i += 1;
        }
        Self(definitions)
    }

    pub const fn as_slice(&self) -> &[(Parameters, ValueDefinitions); NUM_PARAMETERS] {
        &self.0
    }

    /// Lookup the [`ValueDefinitions`] corresponding to the given `parameters`.
    pub const fn get(&self, parameters: &Parameters) -> Option<&ValueDefinitions> {
        let mut idx = 0;
        let len = self.0.len();
        let leaf = parameters.leaf;
        let sub_leaf_start = *parameters.sub_leaf.start();
        let sub_leaf_end = *parameters.sub_leaf.end();
        // Note that as of today const Rust is quite a bit more vorbose than normal Rust.
        // This is why the following implementation doesn't look so idiomatic.
        let is_eax = matches!(parameters.register, CpuidReg::EAX);
        let is_ebx = matches!(parameters.register, CpuidReg::EBX);
        let is_ecx = matches!(parameters.register, CpuidReg::ECX);
        let is_edx = matches!(parameters.register, CpuidReg::EDX);
        while idx < len {
            let (param, defs) = &self.0[idx];
            let matching_leaf = leaf == param.leaf;
            let matching_sub_leaf = (sub_leaf_start >= *param.sub_leaf.start())
                & (sub_leaf_end <= *param.sub_leaf.end());
            let matching_reg = {
                match param.register {
                    CpuidReg::EAX => is_eax,
                    CpuidReg::EBX => is_ebx,
                    CpuidReg::ECX => is_ecx,
                    CpuidReg::EDX => is_edx,
                }
            };
            if matching_leaf & matching_sub_leaf & matching_reg {
                return Some(defs);
            }
            idx += 1;
        }
        None
    }
}
