//! Fails a request body that sends nothing for too long, so a stalled
//! upload frees its connection and upload slot without capping how long a
//! healthy one may stream.

use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use axum::body::Body;
use bytes::Bytes;
use http_body::{Frame, SizeHint};
use pin_project_lite::pin_project;
use tokio::time::Sleep;

pin_project! {
    pub(crate) struct IdleTimeout {
        #[pin]
        inner: Body,
        idle: Duration,
        // Runs while the handler waits on the client, from its first
        // pending poll since data last arrived.
        #[pin]
        waiting: Option<Sleep>,
    }
}

impl IdleTimeout {
    pub fn new(inner: Body, idle: Duration) -> Self {
        Self { inner, idle, waiting: None }
    }
}

impl http_body::Body for IdleTimeout {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let mut this = self.project();
        if let Poll::Ready(frame) = this.inner.poll_frame(cx) {
            this.waiting.set(None);
            return Poll::Ready(frame);
        }
        if this.waiting.is_none() {
            this.waiting.set(Some(tokio::time::sleep(*this.idle)));
        }
        match this.waiting.as_pin_mut().expect("set above").poll(cx) {
            Poll::Ready(()) => {
                let message = format!("the request body sent nothing for {}s", this.idle.as_secs());
                Poll::Ready(Some(Err(axum::Error::new(message))))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::body::{Body, to_bytes};
    use bytes::Bytes;
    use futures::StreamExt;

    use super::IdleTimeout;

    fn trickle(gap: Duration) -> Body {
        let chunks = futures::stream::iter(0..3).then(move |_| async move {
            tokio::time::sleep(gap).await;
            Ok::<_, std::io::Error>(Bytes::from_static(b"chunk"))
        });
        Body::from_stream(chunks)
    }

    #[tokio::test(start_paused = true)]
    async fn slow_bodies_that_keep_sending_finish() {
        let body = Body::new(IdleTimeout::new(trickle(Duration::from_secs(9)), Duration::from_secs(10)));
        assert_eq!(to_bytes(body, usize::MAX).await.unwrap().len(), 15);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_bodies_fail() {
        let body = Body::new(IdleTimeout::new(trickle(Duration::from_secs(11)), Duration::from_secs(10)));
        let err = to_bytes(body, usize::MAX).await.unwrap_err();
        assert!(format!("{err:?}").contains("sent nothing for 10s"), "{err:?}");
    }
}
