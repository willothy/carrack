//! Sending sign-in links: SMTP in production, the log in development, and
//! an in-memory outbox in tests.

use std::sync::{Arc, Mutex};

use carrack_core::{Error, Result};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor, message::Mailbox};

#[derive(Clone, Debug)]
pub struct Mail {
    pub to: String,
    pub subject: String,
    pub body: String,
}

#[derive(Clone)]
pub enum Mailer {
    Smtp {
        transport: AsyncSmtpTransport<Tokio1Executor>,
        from: Mailbox,
    },
    /// Logs every message, links included. Development only.
    Log,
    /// Keeps every message, for tests.
    Memory(Arc<Mutex<Vec<Mail>>>),
}

impl Mailer {
    /// SMTP from a URL such as `smtps://user:password@smtp.example.com` or
    /// `smtp://localhost:1025` (lettre's syntax).
    pub fn smtp(url: &str, from: &str) -> anyhow::Result<Self> {
        let transport = AsyncSmtpTransport::<Tokio1Executor>::from_url(url)?.build();
        Ok(Self::Smtp { transport, from: from.parse()? })
    }

    pub async fn send(&self, mail: Mail) -> Result<()> {
        match self {
            Self::Smtp { transport, from } => {
                let to: Mailbox = mail.to.parse().map_err(|e| Error::invalid(format!("{}: {e}", mail.to)))?;
                let message = Message::builder()
                    .from(from.clone())
                    .to(to)
                    .subject(mail.subject)
                    .body(mail.body)
                    .map_err(Error::internal)?;
                transport.send(message).await.map_err(|e| Error::upstream(format!("sending mail: {e}")))?;
            }
            Self::Log => tracing::info!(to = mail.to, subject = mail.subject, body = mail.body, "mail (not sent)"),
            Self::Memory(outbox) => outbox.lock().expect("outbox poisoned").push(mail),
        }
        Ok(())
    }
}
