//! Badge issuance, lifecycle, doors, name pool, and cutover import.
//!
//! The store is split by responsibility: [`codec`] translates persisted
//! strings, [`rows`] owns SQL and row decoding, [`tx`] appends audit/stream/
//! receipt rows, and the command modules implement the public `BadgeStore`
//! surface without changing any caller-visible API.

mod codec;
mod crew;
mod cutover;
mod doors;
mod helpers;
mod issue;
mod lifecycle;
mod query;
mod rows;
pub(crate) mod tx;

pub(crate) use rows::{insert_badge_tx, load_badge_conn, load_doors_conn};
pub(crate) use tx::{
    append_alert_tx, append_audit_tx, append_stream_tx, check_receipt_tx, save_receipt_tx,
};

#[cfg(test)]
#[path = "../badges_tests.rs"]
mod tests;
