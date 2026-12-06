//! The behavioral contract of `MetaStore`, run against every backend.
//!
//! Each case is an async function taking a fresh, empty store. [`suite!`]
//! expands to one `#[tokio::test]` per case for a backend's fixture, so a
//! new backend runs the whole contract with one line, and a new trait method
//! gets its cases here rather than in one backend's crate.
//!
//! The Postgres fixture needs `CARRACK_TEST_POSTGRES_URL`; without it the
//! Postgres cases pass without running and say so on stderr.

mod audit;
mod cloud;
pub mod faulty;
pub mod fixtures;
mod gc;
mod identity;
mod keys;
mod lifecycle;
mod orgs;
mod packages;
mod search;
mod security;
mod signing;
mod sso;
mod support;
mod tokens;
mod upstream;
mod webhooks;

pub use self::{
    audit::*, cloud::*, gc::*, identity::*, keys::*, lifecycle::*, orgs::*, packages::*, search::*, security::*,
    signing::*, sso::*, tokens::*, upstream::*, webhooks::*,
};

/// Expands to one test per case. `$open` names an async function returning
/// `Option<(guard, store)>`: the guard lives as long as the test, and `None`
/// skips the case. With `after = $check`, each case then hands its guard and
/// store to the async function `$check`, to verify what the case left behind.
#[macro_export]
macro_rules! suite {
    ($open:path) => {
        $crate::suite!($open, after = $crate::keep);
    };
    ($open:path, after = $after:path) => {
        $crate::suite!(@cases $open, $after;
            orgs_and_registries,
            deleting_a_registry_cascades,
            publish_tags_and_cascades,
            tags_and_packages_list_in_byte_order,
            deleting_a_package_cascades,
            deleted_versions_leave_tombstones,
            retention_deletes_leave_tombstones,
            folded_package_names,
            referrers_and_blobs,
            version_metadata_updates,
            version_files_update_in_place,
            maven_releases_leave_tombstones,
            luarocks_versions_gain_files,
            yanking_is_audited_once,
            uploads_round_trip,
            audit_chains_are_per_org,
            audit_pages_and_filters,
            concurrent_audit_appends_keep_one_chain,
            unchanged_writes_are_not_audited,
            tokens_round_trip,
            secrets_are_stable,
            users_memberships_and_teams,
            teams_update_and_cascade,
            sso_connections_replace,
            sso_states_and_codes_are_single_use,
            concurrent_takes_redeem_once,
            saml_connections_replace_oidc_connections,
            saml_assertions_are_accepted_once,
            verified_domains_and_policies_round_trip,
            session_sign_ins_round_trip,
            trust_policies_are_scoped_to_their_org,
            blob_claims_follow_references_and_grace,
            orphan_claims_and_touched_links,
            unreferenced_blobs_page_by_digest,
            stale_uploads_page_by_id,
            conditional_version_deletes,
            leases_runs_and_policies,
            claims_race_links,
            claims_race_publishes,
            claims_race_touches,
            conditional_deletes_race_tags,
            leases_have_one_holder,
            package_search_matches_folded_substrings,
            package_search_pages_and_scopes,
            latest_versions_are_the_newest,
            version_blobs_carry_sizes_and_media_types,
            audit_filters_by_actor_target_and_time,
            upstream_registries_round_trip,
            upstream_entries_replace_and_cascade,
            upstream_entries_keep_their_blobs,
            claims_race_upstream_entries,
            invitations_accept_once,
            org_domains_replace,
            member_suspension_revokes_their_tokens,
            removing_a_member_revokes_their_tokens,
            user_suspension_and_deletion,
            scim_members_provision_and_link,
            pending_users_merge_into_the_person,
            scim_groups_follow_their_teams,
            cloud_link_replaces,
            orgs_are_created_with_their_admin,
            sealed_secrets_reseal_once,
            session_keys_rotate,
            webhooks_round_trip_and_cascade,
            audit_events_enqueue_webhook_deliveries,
            webhook_claims_lease_and_record_attempts,
            webhook_logs_keep_the_newest_attempts,
            failing_webhooks_disable_once,
            concurrent_webhook_claims_take_each_once,
            webhook_secrets_reseal,
            audit_export_cursors_compare_and_swap,
            signature_policies_replace_and_drop_verdicts,
            signature_verdicts_follow_their_versions,
            manifest_parents_are_the_indexes_listing_a_manifest,
            instance_admins_grant_once_and_revoke,
            the_last_instance_admin_keeps_the_role,
            identity_subjects_at_one_issuer,
            org_security_replaces_per_org,
            user_tokens_cover_every_org,
        );
    };
    (@cases $open:path, $after:path; $($case:ident),* $(,)?) => {
        $(
            #[tokio::test]
            async fn $case() {
                if let Some((guard, meta)) = $open().await {
                    $crate::$case(&meta).await;
                    $after(guard, meta).await;
                }
            }
        )*
    };
}

/// The default `after` of [`suite!`]: drops the store, then its guard.
pub async fn keep<G, M>(guard: G, meta: M) {
    drop(meta);
    drop(guard);
}
