//! The body of a response, whichever transport brought it.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Frame, SizeHint};
use hyper::body::Incoming;

/// The body of a response. Every transfer and probe reads it the same way,
/// whatever connection it came over.
pub struct Body(Inner);

enum Inner {
    /// A body hyper reads, over HTTP/1.1 or HTTP/2.
    Hyper(Incoming),
    /// A body read over HTTP/3.
    #[cfg(feature = "http3")]
    H3(Box<super::h3::H3Body>),
}

impl Body {
    pub(crate) fn hyper(body: Incoming) -> Self {
        Self(Inner::Hyper(body))
    }

    #[cfg(feature = "http3")]
    pub(crate) fn h3(body: super::h3::H3Body) -> Self {
        Self(Inner::H3(Box::new(body)))
    }
}

impl http_body::Body for Body {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        match &mut self.get_mut().0 {
            Inner::Hyper(body) => Pin::new(body)
                .poll_frame(cx)
                .map(|frame| frame.map(|f| f.map_err(BodyError::new))),
            #[cfg(feature = "http3")]
            Inner::H3(body) => body.poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.0 {
            Inner::Hyper(body) => body.is_end_stream(),
            #[cfg(feature = "http3")]
            Inner::H3(body) => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.0 {
            Inner::Hyper(body) => body.size_hint(),
            #[cfg(feature = "http3")]
            Inner::H3(body) => body.size_hint(),
        }
    }
}

/// Why a response body could not be read. It reads as the transport's own
/// error does, causes included, so the messages stay what they were.
#[derive(Debug)]
pub struct BodyError(Box<dyn std::error::Error + Send + Sync>);

impl BodyError {
    pub(crate) fn new(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self(e.into())
    }

    /// Whether the connection went silent and auto mode moved its server from
    /// HTTP/3 to TCP.
    pub(crate) fn is_silence(&self) -> bool {
        #[cfg(feature = "http3")]
        return self.0.is::<super::h3::Silence>();
        #[cfg(not(feature = "http3"))]
        return false;
    }
}

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for BodyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}
