//! Invite minting/redemption and the owner device-code flow (Findings #1, #10).
//!
//! Invites minting a badge or a session for owner/chief are always refused:
//! owner sessions open only via passkey on the owner's device and chief
//! sessions only via its launcher.
//!
//! The module is split by command family: [`issue`] mints and withdraws,
//! [`redeem`] redeems, [`device_code`] runs the owner device-code flow, and
//! [`shared`] holds the row, receipt, and session helpers they share.

mod device_code;
mod issue;
mod redeem;
mod shared;

#[cfg(test)]
#[path = "../invites_tests.rs"]
mod tests;
