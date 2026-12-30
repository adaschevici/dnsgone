//! Finds the country this machine's traffic appears to come from.
//!
//! One HTTPS request goes to Cloudflare's trace page, which answers with a
//! few `key=value` lines, among them `loc=` with the country Cloudflare
//! places the caller's public address in. For Cloudflare's own resolver that
//! is the very judgement that decides whether it serves you.
//!
//! The endpoints are fixed. TLS certificates are always verified, against
//! the root set compiled into the binary. The request carries no cookie, no
//! identifier and nothing about the machine; redirects are not followed and
//! no proxy from the environment is used, so the request takes the same path
//! as the machine's DNS queries.

#[cfg(feature = "detect-country")]
use std::sync::Arc;
#[cfg(feature = "detect-country")]
use std::time::Duration;
use std::time::Instant;

#[cfg(any(feature = "detect-country", test))]
use dnsgone_core::dataset::is_country_code;

/// Where the country is asked for, tried in this order. The first is an
/// address, so it works while name resolution is broken.
pub const ENDPOINTS: [&str; 2] = [
    "https://1.1.1.1/cdn-cgi/trace",
    "https://www.cloudflare.com/cdn-cgi/trace",
];

/// Time allowed for each endpoint, from connecting to the last byte, unless
/// the run's deadline is nearer.
#[cfg(feature = "detect-country")]
const TIMEOUT: Duration = Duration::from_secs(5);

/// Most bytes read from an answer. The real page is about 250 bytes.
#[cfg(any(feature = "detect-country", test))]
const MAX_BODY_BYTES: usize = 4096;

/// A detected country and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detected {
    /// ISO 3166-1 alpha-2 code, upper case.
    pub country: String,
    /// The endpoint that answered.
    pub endpoint: &'static str,
}

/// Reads the country out of a trace page.
///
/// The body is untrusted. Only a `loc=` line holding exactly two upper-case
/// letters is accepted. `XX` is what Cloudflare sends when it does not know,
/// and `T1` is what it sends for Tor; neither is a country.
#[cfg(any(feature = "detect-country", test))]
pub fn parse_trace(body: &str) -> Option<String> {
    // Cut at the limit, moving back to a character boundary if needed.
    let end = (0..=body.len().min(MAX_BODY_BYTES))
        .rev()
        .find(|index| body.is_char_boundary(*index))
        .unwrap_or(0);
    let body = body.get(..end).unwrap_or("");
    let mut values = body.lines().filter_map(|line| line.strip_prefix("loc="));
    let value = values.next()?;
    // Two `loc=` lines would be ambiguous; refuse to pick one.
    if values.next().is_some() {
        return None;
    }
    (is_country_code(value) && value != "XX").then(|| value.to_owned())
}

/// Asks each endpoint in turn and returns the first usable country, or a
/// short description of what went wrong at each. No request is started or
/// waited for after `deadline`.
#[cfg(feature = "detect-country")]
pub fn detect(deadline: Instant) -> Result<Detected, String> {
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

    // rustls marks its ring provider as deprecated because it has no
    // post-quantum key exchange. That matters for traffic worth recording
    // today and decrypting later; this request carries nothing secret. The
    // alternative provider needs a C library built at install time.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::WebPki)
        .unversioned_rustls_crypto_provider(Arc::new(provider))
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .max_redirects(0)
        .https_only(true)
        .proxy(None)
        .user_agent(concat!("dnsgone/", env!("CARGO_PKG_VERSION")))
        .tls_config(tls)
        .build()
        .into();

    let mut failures = Vec::new();
    for endpoint in ENDPOINTS {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            failures.push(format!("{endpoint}: not asked, the time limit was reached"));
            continue;
        }
        let request = agent
            .get(endpoint)
            .config()
            .timeout_global(Some(left.min(TIMEOUT)))
            .build();
        let body = request.call().and_then(|mut response| {
            response
                .body_mut()
                .with_config()
                .limit(MAX_BODY_BYTES as u64)
                .read_to_string()
        });
        match body {
            Ok(body) => match parse_trace(&body) {
                Some(country) => return Ok(Detected { country, endpoint }),
                None => failures.push(format!("{endpoint}: the answer names no country")),
            },
            Err(err) => failures.push(format!("{endpoint}: {err}")),
        }
    }
    Err(failures.join("; "))
}

/// This build was made without the HTTPS client.
#[cfg(not(feature = "detect-country"))]
pub fn detect(_deadline: Instant) -> Result<Detected, String> {
    Err("this build was made without country detection; pass --country CC".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRACE: &str = "fl=28f351\nh=1.1.1.1\nip=203.0.113.7\nts=1798527600.123\n\
                         visit_scheme=https\nuag=dnsgone/0.1.0\ncolo=BRU\nsliver=none\n\
                         http=http/1.1\nloc=BE\ntls=TLSv1.3\nsni=off\nwarp=off\ngateway=off\n";

    #[test]
    fn the_country_is_read_from_the_loc_line() {
        assert_eq!(parse_trace(TRACE), Some("BE".to_owned()));
        assert_eq!(parse_trace("loc=FR"), Some("FR".to_owned()));
        assert_eq!(parse_trace("loc=FR\r\nip=x\r\n"), Some("FR".to_owned()));
    }

    #[test]
    fn anything_that_is_not_a_country_is_refused() {
        for body in [
            "",
            "ip=203.0.113.7\n",
            "loc=\n",
            "loc=XX\n",
            "loc=T1\n",
            "loc=be\n",
            "loc=BEL\n",
            "loc=B\n",
            "loc=BE \n",
            " loc=BE\n",
            "xloc=BE\n",
            "loc=BE\nloc=FR\n",
            "loc=BE\nloc=BE\n",
            "loc=\u{1b}[\n",
            "<html>loc=BE</html>",
        ] {
            assert_eq!(parse_trace(body), None, "{body:?}");
        }
    }

    #[test]
    fn only_the_start_of_a_large_answer_is_read() {
        let mut body = "x".repeat(MAX_BODY_BYTES);
        body.push_str("\nloc=BE\n");
        assert_eq!(parse_trace(&body), None);
        // A cut in the middle of a character must not panic.
        let wide = format!("x{}\nloc=BE\n", "é".repeat(MAX_BODY_BYTES));
        assert_eq!(parse_trace(&wide), None);
    }

    #[test]
    fn endpoints_are_https_and_fixed() {
        assert!(ENDPOINTS.iter().all(|e| e.starts_with("https://")));
        assert!(ENDPOINTS.iter().all(|e| e.ends_with("/cdn-cgi/trace")));
    }

    #[test]
    fn line_endings_and_repeats() {
        // A lone carriage return is not a line ending; the value is refused
        // instead of being trimmed into something that looks valid.
        assert_eq!(parse_trace("ip=x\rloc=BE\r"), None);
        assert_eq!(parse_trace("loc=BE\r"), None);
        assert_eq!(parse_trace("loc=BE\r\n"), Some("BE".to_owned()));
        assert_eq!(parse_trace("\n\nloc=BE"), Some("BE".to_owned()));
        // A value that merely contains "loc=" is not the loc line.
        assert_eq!(parse_trace("uag=loc=BE\nloc=FR\n"), Some("FR".to_owned()));
        // A NUL or a tab around the value is not accepted.
        assert_eq!(parse_trace("loc=BE\0\n"), None);
        assert_eq!(parse_trace("loc=\tBE\n"), None);
    }

    #[cfg(not(feature = "detect-country"))]
    #[test]
    fn a_build_without_the_feature_says_so_and_sends_nothing() {
        let err = detect(Instant::now()).unwrap_err();
        assert!(err.contains("without country detection"), "{err}");
    }

    use proptest::prelude::*;

    proptest! {
        /// Whatever the server sends, the result is nothing or a country
        /// code of exactly two upper-case letters.
        #[test]
        fn any_body_gives_nothing_or_a_country_code(body in "(?s).{0,300}") {
            if let Some(country) = parse_trace(&body) {
                prop_assert!(is_country_code(&country));
            }
        }

        #[test]
        fn trace_shaped_bodies_never_panic(
            lines in proptest::collection::vec("(loc|ip|colo|tls)?=?[A-Za-z0-9.:\u{e9}\u{1b} ]{0,6}", 0..20),
        ) {
            if let Some(country) = parse_trace(&lines.join("\n")) {
                prop_assert!(is_country_code(&country));
                prop_assert_ne!(country, "XX");
            }
        }
    }
}
