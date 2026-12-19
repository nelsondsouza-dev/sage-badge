//! Badge model types, identifiers, and pure validation.
//!
//! Everything public is re-exported here so `crate::types::*` paths stay
//! unchanged: [`ids`] holds the typed identifiers and shared constants,
//! [`records`] the persisted records and enums, and [`validate`] the pure
//! invariant and slug/handle checks.

mod ids;
mod records;
mod validate;

pub use ids::*;
pub use records::*;
pub use validate::*;

#[cfg(test)]
mod tests;
