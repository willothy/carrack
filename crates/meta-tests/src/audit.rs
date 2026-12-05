use carrack_core::{
    Digest,
    audit::{Actor, ActorKind, AuditQuery, AuditRecord, GENESIS_HASH, verify_events},
    identity::Role,
    meta::MetaStore,
};
use chrono::Utc;

use crate::support::{actions, audit, events, org, publish, setup, user};

pub async fn audit_chains_are_per_org(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let zeta = org(meta, "zeta").await;
    for i in 0..3 {
        meta.record_audit(&audit(Some(&acme.id), &format!("acme.{i}"))).await.unwrap();
        meta.record_audit(&audit(Some(&zeta.id), &format!("zeta.{i}"))).await.unwrap();
        meta.record_audit(&audit(None, &format!("instance.{i}"))).await.unwrap();
    }
    let instance = events(meta, None).await;
    assert_eq!(actions(&instance), ["org.create", "org.create", "instance.0", "instance.1", "instance.2"]);
    assert!(instance.iter().all(|e| e.org_id.is_none()));
    for (org, prefix) in [(&acme, "acme"), (&zeta, "zeta")] {
        let chain = events(meta, Some(&org.id)).await;
        assert_eq!(actions(&chain), [0, 1, 2].map(|i| format!("{prefix}.{i}")));
        assert!(chain.iter().all(|e| e.org_id.as_deref() == Some(org.id.as_str())));
        assert!(chain.windows(2).all(|w| w[0].seq < w[1].seq && w[1].prev_hash == w[0].hash));
        assert_eq!(chain[0].prev_hash, GENESIS_HASH);
        assert!(verify_events(&chain, GENESIS_HASH.to_owned()).is_ok());
    }
    assert!(verify_events(&instance, GENESIS_HASH.to_owned()).is_ok());

    let event = &events(meta, Some(&acme.id)).await[0];
    assert_eq!(event.target, "t");
    assert_eq!(event.details, serde_json::json!({ "k": [1, 2], "f": 1.5, "s": "x" }));
    assert_eq!(event.ip.as_deref(), Some("127.0.0.1"));
    assert_eq!(event.user_agent, None);
    assert_eq!(event.actor.kind, carrack_core::audit::Actor::system().kind);
}

pub async fn audit_pages_and_filters(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    for i in 0..10 {
        let action = if i % 3 == 0 { "token.create" } else { "version.publish" };
        meta.record_audit(&audit(Some(&acme.id), action)).await.unwrap();
    }
    let all = events(meta, Some(&acme.id)).await;
    assert_eq!(all.len(), 10);

    let query = |before, after, ascending, action: Option<&str>| AuditQuery {
        org_id: Some(acme.id.clone()),
        before,
        after,
        action: action.map(str::to_owned),
        limit: 4,
        ascending,
        ..Default::default()
    };
    let newest = meta.list_audit(&query(None, None, false, None)).await.unwrap();
    assert_eq!(
        newest.iter().map(|e| e.seq).collect::<Vec<_>>(),
        all[6..].iter().rev().map(|e| e.seq).collect::<Vec<_>>()
    );
    let older = meta.list_audit(&query(Some(newest[3].seq), None, false, None)).await.unwrap();
    assert_eq!(
        older.iter().map(|e| e.seq).collect::<Vec<_>>(),
        all[2..6].iter().rev().map(|e| e.seq).collect::<Vec<_>>()
    );

    let first = meta.list_audit(&query(None, None, true, None)).await.unwrap();
    let head = verify_events(&first, GENESIS_HASH.to_owned()).unwrap();
    let second = meta.list_audit(&query(None, Some(first[3].seq), true, None)).await.unwrap();
    assert_eq!(second[0].seq, all[4].seq);
    assert!(verify_events(&second, head).is_ok());

    let tokens = meta.list_audit(&query(None, None, true, Some("token.create"))).await.unwrap();
    assert_eq!(tokens.iter().map(|e| e.seq).collect::<Vec<_>>(), [0, 3, 6, 9].map(|i| all[i].seq));
}

/// Appends racing on one chain must still link each event to the one
/// committed before it.
pub async fn concurrent_audit_appends_keep_one_chain(meta: &dyn MetaStore) {
    let (org, registry) = &setup(meta).await;
    let writes = (0..24).map(|i| async move {
        match i % 3 {
            0 => meta.record_audit(&audit(Some(&org.id), "audit.record")).await.unwrap(),
            1 => {
                let digest = Digest::sha256(format!("m{i}").as_bytes());
                let p = publish(registry, &format!("app-{}", i % 4), &i.to_string(), &digest, &["latest"]);
                meta.publish(&p, &audit(Some(&org.id), "version.publish")).await.unwrap();
            }
            _ => meta.record_audit(&audit(None, "instance.record")).await.unwrap(),
        }
    });
    futures::future::join_all(writes).await;
    let chain = events(meta, Some(&org.id)).await;
    assert_eq!(chain.len(), 1 + 16);
    assert!(verify_events(&chain, GENESIS_HASH.to_owned()).is_ok());
    let instance = events(meta, None).await;
    assert_eq!(instance.len(), 1 + 8);
    assert!(verify_events(&instance, GENESIS_HASH.to_owned()).is_ok());
}

pub async fn unchanged_writes_are_not_audited(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let u = user(meta, &org, "ada@acme.dev").await;
    let before = events(meta, Some(&org.id)).await;
    let a = || audit(Some(&org.id), "noop");
    assert!(!meta.delete_tag("nope", "latest", &a()).await.unwrap());
    assert!(!meta.revoke_token("nope", &a()).await.unwrap());
    assert!(!meta.remove_membership(&org.id, &u.id, &a()).await.unwrap());
    assert!(!meta.remove_team_member("nope", &u.id, &a()).await.unwrap());
    assert!(!meta.delete_sso_connection(&org.id, &a()).await.unwrap());
    assert!(!meta.unlink_blob("nope", &Digest::sha256(b"x"), &a()).await.unwrap());
    meta.delete_registry("nope", &a()).await.unwrap();
    meta.delete_package("nope", &a()).await.unwrap();
    meta.delete_version("nope", &a()).await.unwrap();
    meta.delete_team("nope", &a()).await.unwrap();
    meta.delete_trust_policy("nope", &a()).await.unwrap();
    meta.set_yanked("nope", true, &a()).await.unwrap();
    meta.update_user(&u, None).await.unwrap();
    assert_eq!(events(meta, Some(&org.id)).await.len(), before.len());
    assert!(meta.registry(&org.id, &registry.slug).await.unwrap().is_some());

    meta.set_membership(&org.id, &u.id, Role::Member, &a()).await.unwrap();
    meta.update_user(&u, Some(&audit(Some(&org.id), "user.update"))).await.unwrap();
    assert_eq!(actions(&events(meta, Some(&org.id)).await[before.len()..]), ["noop", "user.update"]);
}

pub async fn audit_filters_by_actor_target_and_time(meta: &dyn MetaStore) {
    let acme = org(meta, "acme").await;
    let ada = Actor { kind: ActorKind::User, id: Some("u1".into()), name: Some("ada@acme.dev".into()), token: None };
    let ci = Actor { kind: ActorKind::Token, id: Some("t1".into()), name: Some("ci".into()), token: None };
    let record = |actor: &Actor, action: &str, target: &str| AuditRecord {
        actor: actor.clone(),
        target: target.to_owned(),
        ..audit(Some(&acme.id), action)
    };
    let first = [
        record(&ada, "token.create", "acme/tokens/t2"),
        record(&ci, "version.publish", "acme/containers/app@1"),
        record(&ci, "version.publish", "acme/charts/app@1"),
    ];
    for r in &first {
        meta.record_audit(r).await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let middle = Utc::now();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    for r in [record(&ada, "token.revoke", "acme/tokens/t2"), record(&ci, "tokens.x", "acme/containers0")] {
        meta.record_audit(&r).await.unwrap();
    }
    let all = events(meta, Some(&acme.id)).await;
    let query = AuditQuery { org_id: Some(acme.id.clone()), limit: 100, ascending: true, ..Default::default() };
    let find = |query: AuditQuery| async move {
        meta.list_audit(&query).await.unwrap().into_iter().map(|e| e.seq).collect::<Vec<_>>()
    };
    let seqs = |indexes: &[usize]| indexes.iter().map(|&i| all[i].seq).collect::<Vec<_>>();

    assert_eq!(find(AuditQuery { actor: Some("u1".into()), ..query.clone() }).await, seqs(&[0, 3]));
    assert_eq!(find(AuditQuery { actor: Some("ada@acme.dev".into()), ..query.clone() }).await, seqs(&[0, 3]));
    assert_eq!(find(AuditQuery { actor: Some("ci".into()), ..query.clone() }).await, seqs(&[1, 2, 4]));
    assert!(find(AuditQuery { actor: Some("ada".into()), ..query.clone() }).await.is_empty());
    assert_eq!(find(AuditQuery { action_prefix: Some("token.".into()), ..query.clone() }).await, seqs(&[0, 3]));
    assert_eq!(find(AuditQuery { action_prefix: Some("token".into()), ..query.clone() }).await, seqs(&[0, 3, 4]));
    assert_eq!(find(AuditQuery { target_prefix: Some("acme/containers/".into()), ..query.clone() }).await, seqs(&[1]));
    assert_eq!(find(AuditQuery { target_prefix: Some("acme/c".into()), ..query.clone() }).await, seqs(&[1, 2, 4]));
    assert!(find(AuditQuery { target_prefix: Some("acme/%".into()), ..query.clone() }).await.is_empty());
    assert_eq!(find(AuditQuery { since: Some(middle), ..query.clone() }).await, seqs(&[3, 4]));
    assert_eq!(find(AuditQuery { until: Some(middle), ..query.clone() }).await, seqs(&[0, 1, 2]));
    assert_eq!(
        find(AuditQuery {
            actor: Some("ci".into()),
            action_prefix: Some("version.".into()),
            target_prefix: Some("acme/charts/".into()),
            until: Some(middle),
            ..query.clone()
        })
        .await,
        seqs(&[2])
    );
    let newest_first = AuditQuery { actor: Some("ci".into()), ascending: false, limit: 2, ..query.clone() };
    assert_eq!(find(newest_first.clone()).await, seqs(&[4, 2]));
    assert_eq!(find(AuditQuery { before: Some(all[2].seq), ..newest_first }).await, seqs(&[1]));
}
