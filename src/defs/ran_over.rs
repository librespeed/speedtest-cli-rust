//! What the data of a test ran over, for its report.

use std::time::Instant;

use crate::http::{ConnectionFacts, TlsFacts};

/// Sums up the connections of the requests whose data counts. Requests end in
/// any order, so what decides is when the first data of each went.
#[derive(Clone, Debug, Default)]
pub struct RanOver {
    /// When each protocol came into use.
    protocols: Vec<(&'static str, Instant)>,
    /// Whether any of the data went without TLS.
    plain: bool,
    /// When the last connection came into use, and what its TLS settled on
    /// where that is known.
    last: Option<(Instant, Option<TlsFacts>)>,
}

impl RanOver {
    /// Takes in what a request ran over whose first data went at `since`.
    pub fn add(&mut self, facts: &ConnectionFacts, since: Instant) {
        self.merge(Self {
            protocols: vec![(facts.protocol, since)],
            plain: !facts.encrypted,
            last: Some((since, facts.tls.clone())),
        });
    }

    pub fn merge(&mut self, other: Self) {
        for (protocol, since) in other.protocols {
            match self.protocols.iter_mut().find(|(p, _)| *p == protocol) {
                Some((_, first)) => *first = since.min(*first),
                None => self.protocols.push((protocol, since)),
            }
        }
        self.plain |= other.plain;
        if let Some((since, _)) = other.last {
            if self.last.as_ref().is_none_or(|(last, _)| since >= *last) {
                self.last = other.last;
            }
        }
    }

    /// Has HTTP/1.0 in place of HTTP/1.1, which only an answer tells apart.
    pub fn as_http_10(mut self) -> Self {
        for (protocol, _) in &mut self.protocols {
            if *protocol == "HTTP/1.1" {
                *protocol = "HTTP/1.0";
            }
        }
        self
    }

    /// The protocols in the order they came into use, joined with "+", and
    /// what the TLS of the last connection settled on, which is absent if any
    /// of the data went without TLS. `None` if there was no data.
    pub fn summary(mut self) -> Option<(String, Option<TlsFacts>)> {
        let (_, tls) = self.last?;
        self.protocols.sort_by_key(|(_, since)| *since);
        let protocols: Vec<_> = self.protocols.iter().map(|(p, _)| *p).collect();
        Some((protocols.join("+"), tls.filter(|_| !self.plain)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    /// What a request ran over: plain HTTP without a cipher.
    fn over(protocol: &'static str, cipher: &str) -> ConnectionFacts {
        ConnectionFacts {
            protocol,
            encrypted: !cipher.is_empty(),
            tls: tls(cipher),
            ..ConnectionFacts::default()
        }
    }

    fn tls(cipher: &str) -> Option<TlsFacts> {
        (!cipher.is_empty()).then(|| TlsFacts {
            version: "TLS 1.3".into(),
            cipher: cipher.into(),
        })
    }

    /// Go's `TestRanOver`, with one case more. The requests come in the order
    /// they ended, each with the second its first data went at.
    #[test]
    fn protocols_come_in_the_order_of_first_use_with_the_last_tls() {
        for (name, requests, protocol, cipher) in [
            (
                "the last TLS",
                &[("HTTP/2.0", "first", 1), ("HTTP/2.0", "last", 2)][..],
                "HTTP/2.0",
                "last",
            ),
            (
                "the last TLS, ended first",
                &[("HTTP/2.0", "last", 2), ("HTTP/2.0", "first", 1)],
                "HTTP/2.0",
                "last",
            ),
            (
                "two protocols",
                &[("HTTP/3.0", "first", 1), ("HTTP/2.0", "last", 2)],
                "HTTP/3.0+HTTP/2.0",
                "last",
            ),
            (
                "two protocols, the second ended first",
                &[("HTTP/2.0", "last", 2), ("HTTP/3.0", "first", 1)],
                "HTTP/3.0+HTTP/2.0",
                "last",
            ),
            (
                "two protocols, both used again",
                &[
                    ("HTTP/3.0", "first", 3),
                    ("HTTP/2.0", "last", 4),
                    ("HTTP/2.0", "first", 2),
                    ("HTTP/3.0", "first", 1),
                ],
                "HTTP/3.0+HTTP/2.0",
                "last",
            ),
            (
                "two protocols, the first used again",
                &[
                    ("HTTP/3.0", "first", 1),
                    ("HTTP/2.0", "first", 2),
                    ("HTTP/3.0", "last", 3),
                ],
                "HTTP/3.0+HTTP/2.0",
                "last",
            ),
            (
                "plain at the end",
                &[("HTTP/2.0", "first", 1), ("HTTP/1.1", "", 2)],
                "HTTP/2.0+HTTP/1.1",
                "",
            ),
            (
                "plain at first",
                &[("HTTP/1.1", "", 1), ("HTTP/1.1", "last", 2)],
                "HTTP/1.1",
                "",
            ),
        ] {
            let start = Instant::now();
            // one phase for each request
            let mut ran_over = RanOver::default();
            for (protocol, cipher, since) in requests {
                let mut phase = RanOver::default();
                phase.add(&over(protocol, cipher), start + Duration::from_secs(*since));
                ran_over.merge(phase);
            }
            assert_eq!(
                ran_over.summary(),
                Some((protocol.to_string(), tls(cipher))),
                "{name}"
            );
        }
        assert_eq!(RanOver::default().summary(), None, "nothing");
    }

    /// A connection that does not say what its TLS settled on, as over HTTP/3
    /// here, is not reported with the TLS of another one.
    #[test]
    fn an_unknown_tls_is_not_taken_from_another_connection() {
        let start = Instant::now();
        let quic = ConnectionFacts {
            encrypted: true,
            ..over("HTTP/3.0", "")
        };
        let tcp = over("HTTP/1.1", "tcp");
        let later = start + Duration::from_secs(1);

        for (first, last, protocol, cipher) in [
            (&tcp, &quic, "HTTP/1.1+HTTP/3.0", ""),
            (&quic, &tcp, "HTTP/3.0+HTTP/1.1", "tcp"),
        ] {
            let mut ran_over = RanOver::default();
            ran_over.add(last, later);
            ran_over.add(first, start);
            assert_eq!(
                ran_over.summary(),
                Some((protocol.to_string(), tls(cipher))),
                "{protocol}"
            );
        }
    }
}
