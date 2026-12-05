use std::time::Duration;

use carrack_core::{
    Digest,
    meta::MetaStore,
    model::{BlobLink, RefKind, VersionRef},
    search::PackageCursor,
};

use crate::support::{audit, publish, registry, setup};

async fn names(meta: &dyn MetaStore, registry_ids: &[String], query: &str) -> Vec<String> {
    meta.search_packages(registry_ids, query, None, 100).await.unwrap().into_iter().map(|p| p.name).collect()
}

pub async fn package_search_matches_folded_substrings(meta: &dyn MetaStore) {
    let (org, containers) = setup(meta).await;
    let all = [containers.id.clone()];
    for name in ["Serde_Json", "serde-yaml", "tokio", "acme/web-api", "x", "aaaa"] {
        let p = publish(&containers, name, "1", &Digest::sha256(name.as_bytes()), &[]);
        meta.publish(&p, &audit(Some(&org.id), "version.publish")).await.unwrap();
    }
    meta.link_blob(
        &containers.id,
        "acme/worker",
        &BlobLink { digest: Digest::sha256(b"l"), size: 1, media_type: None },
    )
    .await
    .unwrap();

    assert_eq!(names(meta, &all, "serde").await, ["Serde_Json", "serde-yaml"]);
    assert_eq!(names(meta, &all, "SERDE-json").await, ["Serde_Json"]);
    assert_eq!(names(meta, &all, "e_y").await, ["serde-yaml"]);
    assert_eq!(names(meta, &all, "de-").await, ["Serde_Json", "serde-yaml"]);
    assert_eq!(names(meta, &all, "acme/").await, ["acme/web-api", "acme/worker"]);
    assert_eq!(names(meta, &all, "worker").await, ["acme/worker"]);
    assert_eq!(names(meta, &all, "web-api").await, ["acme/web-api"]);
    assert_eq!(names(meta, &all, "aaa").await, ["aaaa"]);
    assert_eq!(names(meta, &all, "aaaaa").await, Vec::<String>::new());
    // Queries shorter than a trigram match anywhere in the name too.
    assert_eq!(names(meta, &all, "x").await, ["x"]);
    assert_eq!(names(meta, &all, "io").await, ["tokio"]);
    assert_eq!(names(meta, &all, "N").await, ["Serde_Json"]);
    assert_eq!(names(meta, &all, "/").await, ["acme/web-api", "acme/worker"]);
    for nothing in ["", "%", "_%", "serde%", "$", "o$", "zzz"] {
        assert!(names(meta, &all, nothing).await.is_empty(), "{nothing:?}");
    }

    let tokio = meta.package(&containers.id, "tokio").await.unwrap().unwrap();
    meta.delete_package(&tokio.id, &audit(Some(&org.id), "package.delete")).await.unwrap();
    assert!(names(meta, &all, "tok").await.is_empty());
}

pub async fn package_search_pages_and_scopes(meta: &dyn MetaStore) {
    let (org, containers) = setup(meta).await;
    let charts = registry(meta, &org, "charts").await;
    let other_org = crate::support::org(meta, "zeta").await;
    let foreign = registry(meta, &other_org, "containers").await;
    for (registry, name) in
        [(&containers, "app"), (&containers, "app-web"), (&charts, "app"), (&charts, "zapp"), (&foreign, "app")]
    {
        let p = publish(registry, name, "1", &Digest::sha256(format!("{}{name}", registry.id).as_bytes()), &[]);
        meta.publish(&p, &audit(Some(&registry.org_id), "version.publish")).await.unwrap();
    }
    let acme = [containers.id.clone(), charts.id.clone()];
    let found = meta.search_packages(&acme, "app", None, 100).await.unwrap();
    let mut expected: Vec<_> = found.iter().map(|p| (p.name.clone(), p.id.clone())).collect();
    expected.sort();
    assert_eq!(found.iter().map(|p| (p.name.clone(), p.id.clone())).collect::<Vec<_>>(), expected);
    assert_eq!(
        found.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
        ["app", "app", "app-web", "zapp"],
        "every registry given, none other"
    );
    assert!(found.iter().all(|p| p.registry_id != foreign.id));
    assert_eq!(names(meta, std::slice::from_ref(&charts.id), "app").await, ["app", "zapp"]);
    assert!(meta.search_packages(&[], "app", None, 100).await.unwrap().is_empty());

    let mut pages = Vec::new();
    let mut after: Option<PackageCursor> = None;
    loop {
        let page = meta.search_packages(&acme, "app", after.as_ref(), 2).await.unwrap();
        let Some(last) = page.last() else { break };
        after = Some(PackageCursor { name: last.name.clone(), id: last.id.clone() });
        pages.extend(page.into_iter().map(|p| p.id));
    }
    assert_eq!(pages, found.iter().map(|p| p.id.clone()).collect::<Vec<_>>());
}

pub async fn latest_versions_are_the_newest(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let mut packages = Vec::new();
    for (name, versions) in [("app", ["1.0.0", "2.0.0", "1.5.0"].as_slice()), ("lib", &["0.1.0"])] {
        for version in versions {
            let p = publish(&registry, name, version, &Digest::sha256(format!("{name}{version}").as_bytes()), &[]);
            let published = meta.publish(&p, &audit(Some(&org.id), "version.publish")).await.unwrap();
            packages.push(published.package.id);
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
    }
    let empty = meta
        .link_blob(&registry.id, "empty", &BlobLink { digest: Digest::sha256(b"l"), size: 1, media_type: None })
        .await
        .unwrap();
    packages.push(empty.id.clone());
    packages.dedup();
    let mut latest: Vec<_> =
        meta.latest_versions(&packages).await.unwrap().into_iter().map(|v| (v.package_id, v.version)).collect();
    latest.sort();
    let mut expected = vec![(packages[0].clone(), "1.5.0".to_owned()), (packages[1].clone(), "0.1.0".to_owned())];
    expected.sort();
    assert_eq!(latest, expected);
    assert!(meta.latest_versions(&[]).await.unwrap().is_empty());
    assert!(meta.latest_versions(std::slice::from_ref(&empty.id)).await.unwrap().is_empty());
}

pub async fn version_blobs_carry_sizes_and_media_types(meta: &dyn MetaStore) {
    let (org, registry) = setup(meta).await;
    let config = BlobLink { digest: Digest::sha256(b"config"), size: 7, media_type: Some("application/config".into()) };
    let layer = BlobLink { digest: Digest::sha256(b"layer"), size: 5, media_type: None };
    meta.link_blob(&registry.id, "app", &config).await.unwrap();
    meta.link_blob(&registry.id, "app", &layer).await.unwrap();
    let manifest = Digest::sha256(b"manifest");
    let mut image = publish(&registry, "app", manifest.as_str(), &manifest, &[]);
    image.refs.push(VersionRef { kind: RefKind::Blob, digest: config.digest.clone() });
    image.refs.push(VersionRef { kind: RefKind::Blob, digest: Digest::sha256(b"external") });
    let image = meta.publish(&image, &audit(Some(&org.id), "version.publish")).await.unwrap();
    let index_digest = Digest::sha256(b"index");
    let mut index = publish(&registry, "app", index_digest.as_str(), &index_digest, &["latest"]);
    index.refs = vec![VersionRef { kind: RefKind::Manifest, digest: manifest.clone() }];
    let index = meta.publish(&index, &audit(Some(&org.id), "version.publish")).await.unwrap();
    // The same layer in another package is not this package's.
    meta.publish(&publish(&registry, "other", "1", &Digest::sha256(b"o"), &[]), &audit(Some(&org.id), "v"))
        .await
        .unwrap();

    let mut blobs: Vec<_> = meta
        .version_blobs(&image.package.id)
        .await
        .unwrap()
        .into_iter()
        .map(|b| (b.version_id, b.kind, b.digest, b.size, b.media_type))
        .collect();
    blobs.sort_by(|a, b| (&a.0, a.2.as_str()).cmp(&(&b.0, b.2.as_str())));
    let mut expected = vec![
        (image.version.id.clone(), RefKind::Blob, layer.digest.clone(), Some(5), None),
        (image.version.id.clone(), RefKind::Blob, config.digest.clone(), Some(7), config.media_type.clone()),
        (image.version.id.clone(), RefKind::Blob, Digest::sha256(b"external"), None, None),
        (index.version.id.clone(), RefKind::Manifest, manifest.clone(), None, None),
    ];
    expected.sort_by(|a, b| (&a.0, a.2.as_str()).cmp(&(&b.0, b.2.as_str())));
    assert_eq!(blobs, expected);
    assert!(meta.version_blobs("nope").await.unwrap().is_empty());
}
