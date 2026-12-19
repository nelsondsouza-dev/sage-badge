# Threat model: `COV-BADGE-1` Session Sweep, Management, and Session Ops Tests

Scope: `sage-badge/tests/session_sweep_and_manage.rs`, `sage-badge/tests/session_ops_handlers.rs`.

This change adds integration tests only; no production code is modified. The tests verify existing security and lifecycle invariants across `sage-badge/src/store/sessions/sweep.rs`, `sage-badge/src/store/sessions/manage.rs`, and `sage-badge/src/ops/handlers/session.rs` against real SQLite WAL files and `sage_badge::ops::dispatch`.

## Boundary 1 (`T1`): Session sweep and lifecycle invariants

- Asset: Badge lifecycle state, live session credentials, minted invites, binding-mismatch alerts, and audit/event streams in `BadgeStore` (`sage-badge/src/store/sessions/sweep.rs`, `sage-badge/src/store/sessions/manage.rs`).
- Threat: Term-ended badges keeping live sessions valid, expired sessions (`until` or `max_until`) or minted invites surviving sweep, off-device owner web session reuse, unlogged client binding mismatches, or unauthorized session revocation could allow stale or hijacked credentials to act.
- Mitigation: `sweep_expired` retires due badges while revoking their live sessions and emitting `badge_term_end` audits and `badge.retired` events, lapses sessions past `until`/`max_until`, and lapses expired invites while sparing future/ongoing entries. `renew_session`, `end_session`, `revoke_session`, and `check_credential` enforce session existence, liveness, badge validity/term expiry, `owner_device_required` on owner passkey web sessions, `binding_mismatch` alert and audit persistence, and privilege checks on revocation.
- Verified (`T1`): `sweep_retires_term_ended_badges_revokes_live_sessions_and_skips_future_and_ongoing`, `sweep_lapses_expired_sessions_by_until_and_max_until_and_minted_invites`, `renew_session_enforces_existence_liveness_badge_validity_owner_device_and_binding`, `end_and_revoke_session_enforce_privilege_state_and_audit_stream`, and `check_credential_and_list_sessions_cover_refusals_and_all_four_filters` in `sage-badge/tests/session_sweep_and_manage.rs`.

## Boundary 2 (`T2`): Session-authenticated operation handler boundaries

- Asset: Badge metadata, session lifecycle operations, invite/link issuance, and owner device-code approval dispatched through `sage_badge::ops::dispatch` (`sage-badge/src/ops/handlers/session.rs`).
- Threat: Cross-badge inspection or session termination by non-privileged callers, issuing service link codes for owner/chief badges, or parsing `device-approve` payloads before verifying owner role and passkey assertion could widen privilege or leak state.
- Mitigation: `whoami`, `badge-show`, `badge-list`, and `session-end` enforce self-only access for non-privileged badges and allow cross-badge reads/ends only for privileged callers. `link` refuses owner and chief callers with `link_forbidden` and validates `service`. `device-approve` enforces owner privilege and passkey verification (`owner_device_required`) before parsing payload fields.
- Verified (`T2`): `whoami_badge_show_and_badge_list_enforce_self_vs_privileged_boundaries`, `session_list_door_list_session_renew_and_session_end_enforce_authz`, `crew_request_link_and_pool_free_enforce_privileged_link_ban`, and `device_approve_enforces_owner_and_passkey_before_payload_parse` in `sage-badge/tests/session_ops_handlers.rs`.
