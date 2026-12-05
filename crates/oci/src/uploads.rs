//! Blob uploads: monolithic, chunked, and cross-repository mounts.

use axum::{
    body::Body,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use carrack_core::{
    Digest,
    auth::Action,
    model::{BlobLink, RegistryFormat, Upload, new_id},
};

use crate::{Handler, OciError, Result, names};

impl Handler<'_> {
    fn blob_created(&self, digest: &Digest) -> Response {
        Response::builder()
            .status(StatusCode::CREATED)
            .header(header::LOCATION, self.location(&format!("/blobs/{digest}")))
            .header("docker-content-digest", digest.as_str())
            .header(header::CONTENT_LENGTH, 0)
            .body(Body::empty())
            .expect("valid response")
    }

    fn upload_accepted(&self, status: StatusCode, id: &str, size: i64) -> Response {
        Response::builder()
            .status(status)
            .header(header::LOCATION, self.location(&format!("/blobs/uploads/{id}")))
            .header(header::RANGE, format!("0-{}", (size - 1).max(0)))
            .header("docker-upload-uuid", id)
            .header(header::CONTENT_LENGTH, 0)
            .body(Body::empty())
            .expect("valid response")
    }

    fn query_digest(&self, key: &str) -> Result<Option<Digest>> {
        self.query
            .get(key)
            .map(|value| value.parse().map_err(|_| OciError::digest_invalid(format!("invalid digest {value:?}"))))
            .transpose()
    }

    async fn link(&self, digest: &Digest, size: i64) -> Result<()> {
        let link = BlobLink { digest: digest.clone(), size, media_type: None };
        self.carrack.link_blob(&self.repo.registry, self.repo.name.package, &link).await?;
        Ok(())
    }

    /// Links a blob from another repository the caller can read, if it exists there.
    async fn try_mount(&self, digest: &Digest, from: &str) -> Result<bool> {
        let Some(source) = names::split(from) else {
            return Ok(false);
        };
        let Ok((_, registry)) = self.carrack.resolve(source.org, source.registry).await else {
            return Ok(false);
        };
        if registry.format != RegistryFormat::Oci
            || !self.ctx.principal.can(&registry, Some(source.package), Action::Read)
        {
            return Ok(false);
        }
        let Some(package) = self.carrack.meta.package(&registry.id, source.package).await? else {
            return Ok(false);
        };
        let Some(link) = self.carrack.meta.package_blob(&package.id, digest).await? else {
            return Ok(false);
        };
        // A blob collected since the source linked it is uploaded instead.
        match self.carrack.link_blob(&self.repo.registry, self.repo.name.package, &link).await {
            Ok(_) => Ok(true),
            Err(carrack_core::Error::Conflict(_)) => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    /// `POST /blobs/uploads/`: mounts with `mount`+`from`, stores the body in
    /// one request with `digest`, or opens a session for chunked uploads.
    pub(crate) async fn start_upload(&self, body: Body) -> Result<Response> {
        if let (Some(mount), Some(from)) = (self.query_digest("mount")?, self.query.get("from"))
            && self.try_mount(&mount, from).await?
        {
            return Ok(self.blob_created(&mount));
        }
        let id = new_id();
        if let Some(digest) = self.query_digest("digest")? {
            let written = self.carrack.blobs.write_part(&id, 0, 0, body.into_data_stream()).await?;
            let parts = i64::from(written > 0);
            if let Err(err) = self.carrack.blobs.finalize(&id, parts, written, &digest).await {
                self.carrack.blobs.discard_upload(&id, parts).await?;
                return Err(err.into());
            }
            self.link(&digest, written as i64).await?;
            return Ok(self.blob_created(&digest));
        }
        let upload = Upload {
            id: id.clone(),
            registry_id: self.repo.registry.id.clone(),
            package_name: self.repo.name.package.to_owned(),
            size: 0,
            parts: 0,
            created_at: chrono::Utc::now(),
        };
        self.carrack.meta.create_upload(&upload).await?;
        Ok(self.upload_accepted(StatusCode::ACCEPTED, &id, 0))
    }

    async fn upload(&self, id: &str) -> Result<Upload> {
        match self.carrack.meta.upload(id).await? {
            Some(upload)
                if upload.registry_id == self.repo.registry.id && upload.package_name == self.repo.name.package =>
            {
                Ok(upload)
            }
            _ => Err(OciError::upload_unknown()),
        }
    }

    pub(crate) async fn upload_status(&self, id: &str) -> Result<Response> {
        let upload = self.upload(id).await?;
        Ok(self.upload_accepted(StatusCode::NO_CONTENT, id, upload.size))
    }

    /// Appends a chunk. A `Content-Range` must start where the upload ends.
    async fn append(&self, upload: Upload, body: Body) -> Result<Upload> {
        if let Some(range) = self.headers.get(header::CONTENT_RANGE).and_then(|v| v.to_str().ok()) {
            let start = range.trim_start_matches("bytes ").split('-').next().and_then(|s| s.parse::<i64>().ok());
            if start != Some(upload.size) {
                return Err(OciError::new(
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    "BLOB_UPLOAD_INVALID",
                    format!("chunk must start at byte {}", upload.size),
                ));
            }
        }
        let written = self
            .carrack
            .blobs
            .write_part(&upload.id, upload.parts, upload.size as u64, body.into_data_stream())
            .await?;
        if written == 0 {
            return Ok(upload);
        }
        let upload = Upload { size: upload.size + written as i64, parts: upload.parts + 1, ..upload };
        self.carrack.meta.update_upload(&upload.id, upload.size, upload.parts).await?;
        Ok(upload)
    }

    pub(crate) async fn patch_upload(&self, id: &str, body: Body) -> Result<Response> {
        let upload = self.append(self.upload(id).await?, body).await?;
        Ok(self.upload_accepted(StatusCode::ACCEPTED, id, upload.size))
    }

    /// `PUT` closes the upload, with an optional final chunk, and verifies the digest.
    pub(crate) async fn finish_upload(&self, id: &str, body: Body) -> Result<Response> {
        let digest = self
            .query_digest("digest")?
            .ok_or_else(|| OciError::digest_invalid("digest query parameter is required"))?;
        let upload = self.append(self.upload(id).await?, body).await?;
        self.carrack.blobs.finalize(&upload.id, upload.parts, upload.size as u64, &digest).await?;
        self.link(&digest, upload.size).await?;
        self.carrack.meta.delete_upload(&upload.id).await?;
        Ok(self.blob_created(&digest))
    }

    pub(crate) async fn cancel_upload(&self, id: &str) -> Result<Response> {
        let upload = self.upload(id).await?;
        self.carrack.blobs.discard_upload(&upload.id, upload.parts).await?;
        self.carrack.meta.delete_upload(&upload.id).await?;
        Ok(StatusCode::NO_CONTENT.into_response())
    }
}
