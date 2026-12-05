//! A SAML 2.0 service provider for Carrack: reading an identity provider's
//! metadata, describing the service provider in metadata of its own, sending
//! the browser to the IdP with an AuthnRequest (HTTP-Redirect binding), and
//! verifying the Response it posts back (HTTP-POST binding).
//!
//! Every byte of a Response is hostile until verified, so verification is
//! strict and fails closed:
//!
//! - The XML parser refuses DTDs (so no entities, external or internal), and
//!   documents, nodes, and nesting are bounded.
//! - A signature is checked only against the certificates configured for the
//!   IdP; keys inside the document are ignored. Only RSA (2048 bits or more)
//!   and ECDSA P-256 with SHA-256 or stronger are accepted, with exclusive
//!   canonicalization and the enveloped-signature transform, and a single
//!   reference to the element that holds the signature.
//! - Signature wrapping cannot move what is consumed: `ID`s must be unique,
//!   the document must be one `Response` holding exactly one `Assertion` and
//!   no other assertion anywhere, and every value is read from the element
//!   whose signature was verified, held by reference, never found again by
//!   searching the document.
//! - Comments and processing instructions inside the response are refused,
//!   so text cannot be split by content the signature does not cover (the
//!   `NameID` comment-injection attack).
//! - The assertion must be addressed to this SP (`Audience`, `Recipient`,
//!   `Destination`), answer the request this SP sent (`InResponseTo`) or, for
//!   IdP-initiated sign-in, none, and be within its validity window with
//!   [`CLOCK_SKEW`] of tolerance. Callers keep its `ID` until
//!   [`Assertion::replay_until`] so it is accepted once.

mod c14n;
mod dsig;
mod error;
mod metadata;
mod request;
mod response;
#[cfg(feature = "testing")]
pub mod testing;
mod xml;

pub use self::{
    dsig::Certificate,
    error::{Result, SamlError},
    metadata::{IdpMetadata, ServiceProvider, fetch_metadata, parse_idp_metadata},
    request::{AuthnRequest, authn_request},
    response::{Assertion, Attribute, Expected, decode_response, verify_response},
};

/// How far the IdP's clock may be from ours.
pub const CLOCK_SKEW: chrono::Duration = chrono::Duration::seconds(60);

/// The largest `SAMLResponse` form value accepted, base64-encoded.
pub const MAX_RESPONSE_BYTES: usize = 512 * 1024;

/// The largest metadata document accepted.
pub const MAX_METADATA_BYTES: usize = 1024 * 1024;

pub(crate) const PROTOCOL_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
pub(crate) const ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
pub(crate) const METADATA_NS: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
pub(crate) const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub(crate) const HTTP_REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
pub(crate) const HTTP_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
