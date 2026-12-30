//! One DNS query to one resolver, to see whether it serves this network.
//!
//! The query is always for the same neutral name, never for a name taken
//! from the user's files or history. It goes over UDP with a random ID from
//! an OS-chosen port, and over TCP only if the resolver says the answer was
//! truncated. Everything has a timeout and a fixed number of attempts, so a
//! run sends at most a handful of packets per resolver. Every wait is also
//! cut short by the deadline of the whole run, which the caller passes in.
//!
//! The response is untrusted. It is used only if it is a response, carries
//! the ID and the question that were sent, and parses; anything else is
//! ignored as if it had not arrived. For the probe, only the header, the
//! question and the OPT record are read. For a TXT lookup the answer records
//! are read as well, a bounded number of them and a bounded amount of text.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::str::FromStr;
use std::time::{Duration, Instant};

use dnsgone_core::ProbeResult;
use domain::base::iana::{Class, Rcode, Rtype};
use domain::base::opt::exterr::ExtendedError;
use domain::base::{Message, MessageBuilder, Name};
use domain::rdata::Txt;
use serde::Serialize;

/// The name every probe asks for. It is reserved for documentation
/// (RFC 2606), resolves everywhere, and reveals nothing about the user.
pub const PROBE_NAME: &str = "example.com";

/// The port resolvers listen on.
pub const DNS_PORT: u16 = 53;

/// How long to wait for each attempt, unless the run's deadline is nearer.
const TIMEOUT: Duration = Duration::from_secs(3);

/// UDP attempts per resolver: one query and one retry.
const UDP_ATTEMPTS: u32 = 2;

/// Largest UDP answer asked for (EDNS), the value recommended to avoid
/// fragmentation. The receive buffer is a little larger.
const UDP_PAYLOAD: u16 = 1232;
const UDP_BUFFER: usize = 2048;

/// Datagrams looked at per attempt before giving up, so that a flood of
/// junk cannot keep a probe busy until the timeout.
const MAX_DATAGRAMS: u32 = 8;

/// Extended DNS Errors (RFC 8914) that mean "answered, on purpose, with no
/// service": Blocked, Censored, Filtered, Prohibited.
const POLICY_ERRORS: [u16; 4] = [15, 16, 17, 18];

/// Extended errors reported per answer.
const MAX_EXTENDED_ERRORS: usize = 8;

/// TXT records read from one answer, and the most text kept from each.
const MAX_TXT_RECORDS: usize = 8;
const MAX_TXT_BYTES: usize = 255;

/// What a resolver said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Answer {
    /// Response code, as text: `NOERROR`, `REFUSED`, ...
    pub rcode: String,
    /// Number of answer records.
    pub answers: u16,
    /// Extended DNS Error codes (RFC 8914), if any.
    pub extended_errors: Vec<u16>,
    /// `udp` or `tcp`.
    pub transport: &'static str,
}

/// What happened to a probe, for people and for `--json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Detail {
    /// A valid response arrived.
    Answer(Answer),
    /// Nothing valid arrived in time.
    Timeout,
    /// The run's time limit was reached before this query; nothing was sent.
    NotSent,
    /// The query could not be sent or the connection failed.
    NetworkError {
        /// The operating system's description.
        message: String,
    },
}

/// The outcome of probing one resolver address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbeReport {
    /// The resolver that was asked.
    pub address: IpAddr,
    /// The conclusion.
    pub result: ProbeResult,
    /// What it rests on.
    pub detail: Detail,
}

/// Why a datagram was not accepted as the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejected {
    /// Not parseable as a DNS message.
    Malformed,
    /// A query, not a response.
    NotAResponse,
    /// The ID differs from the one sent.
    WrongId,
    /// The question differs from the one sent.
    WrongQuestion,
}

/// A response that passed validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    rcode: Rcode,
    answers: u16,
    extended_errors: Vec<u16>,
    truncated: bool,
    /// Text of the TXT answer records, for a TXT question only.
    texts: Vec<String>,
}

/// What a TXT lookup through a resolver showed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "records", rename_all = "snake_case")]
pub enum TxtOutcome {
    /// The name has TXT records; their text, strings joined by a space.
    Records(Vec<String>),
    /// A clear "no": the name does not exist or has no TXT record.
    Absent,
    /// A failure, a refusal, a timeout or a network error.
    Unusable,
}

/// Builds the probe query: `example.com. IN A`, recursion desired, with an
/// EDNS record so the resolver can attach an Extended DNS Error. No EDNS
/// Client Subnet option is sent.
#[cfg(test)]
pub fn build_query(id: u16) -> io::Result<Vec<u8>> {
    build_query_for(id, PROBE_NAME, Rtype::A)
}

/// Builds a query for `name` and `qtype` with the same properties.
fn build_query_for(id: u16, name: &str, qtype: Rtype) -> io::Result<Vec<u8>> {
    fn invalid<E>(_: E) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, "cannot build the DNS query")
    }
    let name = Name::<Vec<u8>>::from_str(name).map_err(invalid)?;
    let mut builder = MessageBuilder::new_vec();
    builder.header_mut().set_id(id);
    builder.header_mut().set_rd(true);
    let mut question = builder.question();
    question.push((name, qtype)).map_err(invalid)?;
    let mut additional = question.additional();
    additional
        .opt(|opt| {
            opt.set_udp_payload_size(UDP_PAYLOAD);
            Ok(())
        })
        .map_err(invalid)?;
    Ok(additional.finish())
}

/// Validates `bytes` as the response to the query with this `id`.
#[cfg(test)]
pub fn parse_response(id: u16, bytes: &[u8]) -> Result<Parsed, Rejected> {
    parse_response_for(id, PROBE_NAME, Rtype::A, bytes)
}

/// Validates `bytes` as the response to a query for `name` and `qtype`.
fn parse_response_for(id: u16, name: &str, qtype: Rtype, bytes: &[u8]) -> Result<Parsed, Rejected> {
    let message = Message::from_octets(bytes).map_err(|_| Rejected::Malformed)?;
    let header = message.header();
    if !header.qr() {
        return Err(Rejected::NotAResponse);
    }
    if header.id() != id {
        return Err(Rejected::WrongId);
    }
    let question = message
        .sole_question()
        .map_err(|_| Rejected::WrongQuestion)?;
    let expected = Name::<Vec<u8>>::from_str(name).map_err(|_| Rejected::Malformed)?;
    if question.qtype() != qtype || question.qclass() != Class::IN || question.qname() != &expected
    {
        return Err(Rejected::WrongQuestion);
    }

    let mut rcode = header.rcode();
    let mut extended_errors = Vec::new();
    if let Some(opt) = message.opt() {
        // The OPT record carries the upper bits of the response code.
        rcode = opt.rcode(header).rcode();
        for error in opt.opt().iter::<ExtendedError<_>>().flatten() {
            if extended_errors.len() >= MAX_EXTENDED_ERRORS {
                break;
            }
            extended_errors.push(u16::from(error.code()));
        }
    }
    let texts = if qtype == Rtype::TXT {
        txt_records(&message)
    } else {
        Vec::new()
    };
    Ok(Parsed {
        rcode,
        answers: message.header_counts().ancount(),
        extended_errors,
        truncated: header.tc(),
        texts,
    })
}

/// The text of the TXT records in the answer section. Reading stops at the
/// first record that does not parse, and at fixed limits, so a hostile
/// answer costs a bounded amount of work and memory.
fn txt_records(message: &Message<&[u8]>) -> Vec<String> {
    let mut texts = Vec::new();
    let Ok(answer) = message.answer() else {
        return texts;
    };
    for record in answer.limit_to_in::<Txt<_>>() {
        if texts.len() >= MAX_TXT_RECORDS {
            break;
        }
        let Ok(record) = record else { break };
        let mut text: Vec<u8> = Vec::new();
        for part in record.data().iter() {
            if !text.is_empty() && text.len() < MAX_TXT_BYTES {
                text.push(b' ');
            }
            let room = MAX_TXT_BYTES.saturating_sub(text.len());
            text.extend(part.iter().take(room));
        }
        texts.push(String::from_utf8_lossy(&text).into_owned());
    }
    texts
}

/// Decides what an answer means for "does this resolver serve me".
///
/// A refusal, a server failure or a policy error is "not serving". A normal
/// answer is "serving". Anything else, such as NXDOMAIN for a name that
/// exists, is not what a resolver that left a country sends. It is more
/// likely a captive portal or a network that intercepts DNS, so it is
/// reported as no usable answer instead of a verdict.
pub fn classify(parsed: &Parsed) -> ProbeResult {
    let policy = parsed
        .extended_errors
        .iter()
        .any(|code| POLICY_ERRORS.contains(code));
    if policy || parsed.rcode == Rcode::REFUSED || parsed.rcode == Rcode::SERVFAIL {
        ProbeResult::NotServing
    } else if parsed.rcode == Rcode::NOERROR {
        ProbeResult::Serving
    } else {
        ProbeResult::NoAnswer
    }
}

/// The report for a resolver that was not asked because the run's time
/// limit had been reached.
pub fn not_sent(address: IpAddr) -> ProbeReport {
    ProbeReport {
        address,
        result: ProbeResult::NoAnswer,
        detail: Detail::NotSent,
    }
}

/// The time one network step may take: the usual timeout, or what is left
/// until `deadline` if that is less. `None` once the deadline has passed.
fn step_limit(deadline: Instant) -> Option<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    (!left.is_zero()).then(|| left.min(TIMEOUT))
}

/// Sends the probe query to `target` and reports what came back. Nothing
/// is sent or waited for after `deadline`.
pub fn probe(target: SocketAddr, deadline: Instant) -> ProbeReport {
    if step_limit(deadline).is_none() {
        return not_sent(target.ip());
    }
    let (result, detail) = match exchange(target, PROBE_NAME, Rtype::A, deadline) {
        Ok(Some((parsed, transport))) => (
            classify(&parsed),
            Detail::Answer(Answer {
                rcode: parsed.rcode.to_string(),
                answers: parsed.answers,
                extended_errors: parsed.extended_errors,
                transport,
            }),
        ),
        Ok(None) => (ProbeResult::NoAnswer, Detail::Timeout),
        Err(err) => (
            ProbeResult::NoAnswer,
            Detail::NetworkError {
                message: err.to_string(),
            },
        ),
    };
    ProbeReport {
        address: target.ip(),
        result,
        detail,
    }
}

/// Asks `target` for the TXT records of `name`, with the same limits and
/// validation as the probe. Nothing is sent or waited for after `deadline`.
pub fn lookup_txt(target: SocketAddr, name: &str, deadline: Instant) -> TxtOutcome {
    match exchange(target, name, Rtype::TXT, deadline) {
        Ok(Some((parsed, _))) => txt_outcome(&parsed),
        Ok(None) | Err(_) => TxtOutcome::Unusable,
    }
}

fn txt_outcome(parsed: &Parsed) -> TxtOutcome {
    if parsed.rcode == Rcode::NOERROR && !parsed.texts.is_empty() {
        TxtOutcome::Records(parsed.texts.clone())
    } else if parsed.rcode == Rcode::NXDOMAIN || parsed.rcode == Rcode::NOERROR {
        TxtOutcome::Absent
    } else {
        TxtOutcome::Unusable
    }
}

fn random_id() -> io::Result<u16> {
    let mut bytes = [0u8; 2];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    Ok(u16::from_be_bytes(bytes))
}

fn is_timeout(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// `Ok(None)` means nothing valid arrived in time.
fn exchange(
    target: SocketAddr,
    name: &str,
    qtype: Rtype,
    deadline: Instant,
) -> io::Result<Option<(Parsed, &'static str)>> {
    let local: SocketAddr = match target {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    for _ in 0..UDP_ATTEMPTS {
        // No retry once the run is out of time.
        let Some(limit) = step_limit(deadline) else {
            break;
        };
        // A new socket per attempt: a new source port and a new ID.
        let socket = UdpSocket::bind(local)?;
        // Connected, so the kernel drops datagrams from any other address.
        socket.connect(target)?;
        let id = random_id()?;
        socket.send(&build_query_for(id, name, qtype)?)?;
        match receive_udp(&socket, id, name, qtype, limit)? {
            Some(parsed) if parsed.truncated => {
                return exchange_tcp(target, name, qtype, deadline)
                    .map(|parsed| parsed.map(|p| (p, "tcp")));
            }
            Some(parsed) => return Ok(Some((parsed, "udp"))),
            None => {}
        }
    }
    Ok(None)
}

fn receive_udp(
    socket: &UdpSocket,
    id: u16,
    name: &str,
    qtype: Rtype,
    limit: Duration,
) -> io::Result<Option<Parsed>> {
    let deadline = Instant::now() + limit;
    let mut buffer = [0u8; UDP_BUFFER];
    for _ in 0..MAX_DATAGRAMS {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        socket.set_read_timeout(Some(remaining))?;
        let length = match socket.recv(&mut buffer) {
            Ok(length) => length,
            Err(err) if is_timeout(&err) => break,
            Err(err) => return Err(err),
        };
        // Anything that is not the answer to this query is ignored.
        if let Some(bytes) = buffer.get(..length)
            && let Ok(parsed) = parse_response_for(id, name, qtype, bytes)
        {
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

/// Fills `buffer` from `stream`, giving up with a timeout error once
/// `deadline` has passed, however the bytes are spread over time.
fn read_exact_until(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut filled = 0;
    while let Some(rest) = buffer.get_mut(filled..)
        && !rest.is_empty()
    {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(rest) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => filled = filled.saturating_add(count),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn exchange_tcp(
    target: SocketAddr,
    name: &str,
    qtype: Rtype,
    overall: Instant,
) -> io::Result<Option<Parsed>> {
    let Some(limit) = step_limit(overall) else {
        return Ok(None);
    };
    let id = random_id()?;
    let query = build_query_for(id, name, qtype)?;
    let Ok(length) = u16::try_from(query.len()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "query too long",
        ));
    };
    let mut stream = match TcpStream::connect_timeout(&target, limit) {
        Ok(stream) => stream,
        Err(err) if is_timeout(&err) => return Ok(None),
        Err(err) => return Err(err),
    };
    // One time limit for the whole exchange. A timeout per read would let a
    // server that sends a byte every few seconds hold the probe for hours.
    let Some(limit) = step_limit(overall) else {
        return Ok(None);
    };
    let deadline = Instant::now() + limit;
    stream.set_write_timeout(Some(limit))?;

    let mut framed = Vec::with_capacity(query.len().saturating_add(2));
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(&query);
    let read = |stream: &mut TcpStream| -> io::Result<Vec<u8>> {
        stream.write_all(&framed)?;
        let mut prefix = [0u8; 2];
        read_exact_until(stream, &mut prefix, deadline)?;
        // The length prefix bounds the allocation at 65,535 bytes.
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        read_exact_until(stream, &mut body, deadline)?;
        Ok(body)
    };
    match read(&mut stream) {
        Ok(body) => Ok(parse_response_for(id, name, qtype, &body).ok()),
        Err(err) if is_timeout(&err) || err.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    /// A deadline no test reaches.
    fn later() -> Instant {
        Instant::now() + Duration::from_secs(600)
    }

    fn probe(target: SocketAddr) -> ProbeReport {
        super::probe(target, later())
    }

    fn lookup_txt(target: SocketAddr, name: &str) -> TxtOutcome {
        super::lookup_txt(target, name, later())
    }

    /// Builds a response to `query` with the given code and extended errors.
    fn response(query: &[u8], rcode: Rcode, extended: &[u16], answers: bool) -> Vec<u8> {
        let query = Message::from_octets(query).unwrap();
        let mut answer = MessageBuilder::new_vec()
            .start_answer(&query, rcode)
            .unwrap();
        if answers {
            let name = Name::<Vec<u8>>::from_str(PROBE_NAME).unwrap();
            answer
                .push((
                    name,
                    60,
                    domain::rdata::A::new(Ipv4Addr::new(93, 184, 215, 14)),
                ))
                .unwrap();
        }
        let mut additional = answer.additional();
        additional
            .opt(|opt| {
                opt.set_udp_payload_size(UDP_PAYLOAD);
                for code in extended {
                    opt.push(&ExtendedError::<Vec<u8>>::new((*code).into(), None).unwrap())?;
                }
                Ok(())
            })
            .unwrap();
        additional.finish()
    }

    fn id_of(query: &[u8]) -> u16 {
        u16::from_be_bytes([query[0], query[1]])
    }

    /// A UDP server on 127.0.0.1 that answers each datagram with whatever
    /// `reply` returns for it.
    fn udp_server(
        replies: usize,
        reply: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
    ) -> SocketAddr {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = socket.local_addr().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            let mut served = 0;
            while served < replies {
                let (length, peer) = match socket.recv_from(&mut buffer) {
                    Ok(received) => received,
                    // Windows reports a datagram that was sent to a socket
                    // the client had already closed as an error on the
                    // next receive. It says nothing about the next query.
                    Err(err) if err.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(_) => return,
                };
                served += 1;
                for datagram in reply(&buffer[..length]) {
                    let _ = socket.send_to(&datagram, peer);
                }
            }
        });
        addr
    }

    #[test]
    fn the_query_is_minimal_and_carries_no_client_subnet() {
        let query = build_query(0xbeef).unwrap();
        let message = Message::from_octets(query.as_slice()).unwrap();
        assert_eq!(message.header().id(), 0xbeef);
        assert!(message.header().rd());
        assert!(!message.header().qr());
        let question = message.sole_question().unwrap();
        assert_eq!(question.qname().to_string(), PROBE_NAME);
        assert_eq!(question.qtype(), Rtype::A);
        let opt = message.opt().unwrap();
        assert_eq!(opt.udp_payload_size(), UDP_PAYLOAD);
        // No EDNS options at all, so in particular no Client Subnet.
        assert_eq!(
            opt.opt()
                .iter::<domain::base::opt::AllOptData<_, _>>()
                .count(),
            0
        );
        assert_eq!(query.len(), 40);
    }

    #[test]
    fn a_normal_answer_means_serving() {
        let target = udp_server(1, |q| vec![response(q, Rcode::NOERROR, &[], true)]);
        let report = probe(target);
        assert_eq!(report.result, ProbeResult::Serving);
        assert_eq!(
            report.detail,
            Detail::Answer(Answer {
                rcode: "NOERROR".to_owned(),
                answers: 1,
                extended_errors: vec![],
                transport: "udp",
            })
        );
    }

    #[test]
    fn refusals_failures_and_policy_errors_mean_not_serving() {
        for (rcode, extended) in [
            (Rcode::REFUSED, vec![18]),
            (Rcode::REFUSED, vec![]),
            (Rcode::SERVFAIL, vec![]),
            (Rcode::NXDOMAIN, vec![15]),
            // An empty "success" that says it was censored is not service.
            (Rcode::NOERROR, vec![16]),
        ] {
            let ext = extended.clone();
            let target = udp_server(1, move |q| vec![response(q, rcode, &ext, false)]);
            let report = probe(target);
            assert_eq!(
                report.result,
                ProbeResult::NotServing,
                "{rcode} {extended:?}"
            );
            let Detail::Answer(answer) = report.detail else {
                panic!("expected an answer");
            };
            assert_eq!(answer.rcode, rcode.to_string());
            assert_eq!(answer.extended_errors, extended);
        }
    }

    #[test]
    fn an_unexpected_response_code_is_not_a_verdict() {
        // What a network that intercepts DNS might send.
        for rcode in [Rcode::NXDOMAIN, Rcode::FORMERR, Rcode::NOTIMP] {
            let target = udp_server(1, move |q| vec![response(q, rcode, &[], false)]);
            let report = probe(target);
            assert_eq!(report.result, ProbeResult::NoAnswer, "{rcode}");
            assert!(matches!(report.detail, Detail::Answer(_)));
        }
    }

    #[test]
    fn an_unrelated_extended_error_does_not_change_a_normal_answer() {
        // 3 is "Stale Answer".
        let target = udp_server(1, |q| vec![response(q, Rcode::NOERROR, &[3], true)]);
        assert_eq!(probe(target).result, ProbeResult::Serving);
    }

    #[test]
    fn forged_and_broken_datagrams_are_ignored_until_the_real_answer() {
        let target = udp_server(1, |q| {
            let mut wrong_id = response(q, Rcode::REFUSED, &[18], false);
            wrong_id[0] ^= 0xff;
            let mut echoed_query = q.to_vec();
            echoed_query[0] = q[0];
            // Same ID, but the question is for another name.
            let mut other = build_query(id_of(q)).unwrap();
            other[2] |= 0x80; // QR
            other[13] = b'X';
            vec![
                wrong_id,
                echoed_query,
                other,
                vec![],
                vec![0xff; 11],
                vec![0u8; 2048],
                response(q, Rcode::NOERROR, &[], true),
            ]
        });
        let report = probe(target);
        assert_eq!(report.result, ProbeResult::Serving, "{report:?}");
    }

    #[test]
    fn only_junk_is_no_answer_and_does_not_take_forever() {
        let started = Instant::now();
        let target = udp_server(2, |q| {
            let mut wrong_id = response(q, Rcode::REFUSED, &[18], false);
            wrong_id[1] ^= 0x01;
            vec![wrong_id; 50]
        });
        let report = probe(target);
        assert_eq!(report.result, ProbeResult::NoAnswer);
        assert_eq!(report.detail, Detail::Timeout);
        // Two attempts of eight datagrams each, not two full timeouts.
        assert!(started.elapsed() < TIMEOUT);
    }

    #[test]
    fn nothing_is_sent_once_the_run_is_out_of_time() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target = socket.local_addr().unwrap();
        let report = super::probe(target, Instant::now());
        assert_eq!(report, not_sent(target.ip()));
        assert_eq!(report.result, ProbeResult::NoAnswer);
        assert_eq!(
            super::lookup_txt(target, "marker.example.net", Instant::now()),
            TxtOutcome::Unusable
        );
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut buffer = [0u8; 512];
        assert!(socket.recv_from(&mut buffer).is_err());
    }

    #[test]
    fn the_run_deadline_cuts_a_silent_probe_short() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target = socket.local_addr().unwrap();
        let limit = Duration::from_millis(400);
        let started = Instant::now();
        let report = super::probe(target, started + limit);
        let elapsed = started.elapsed();
        assert_eq!(report.result, ProbeResult::NoAnswer);
        assert_eq!(report.detail, Detail::Timeout);
        assert!(elapsed >= limit, "{elapsed:?}");
        // Far less than one ordinary attempt, and no retry after the limit.
        assert!(elapsed < TIMEOUT, "{elapsed:?}");
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut buffer = [0u8; 512];
        assert!(socket.recv_from(&mut buffer).is_ok());
        assert!(socket.recv_from(&mut buffer).is_err());
    }

    #[test]
    fn the_run_deadline_cuts_a_slow_tcp_answer_short() {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = tcp.local_addr().unwrap().port();
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
        thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            let (length, peer) = udp.recv_from(&mut buffer).unwrap();
            let mut truncated = response(&buffer[..length], Rcode::NOERROR, &[], false);
            truncated[2] |= 0x02; // TC
            udp.send_to(&truncated, peer).unwrap();
            // Accept the connection and then say nothing.
            let (stream, _) = tcp.accept().unwrap();
            thread::sleep(Duration::from_secs(5));
            drop(stream);
        });
        let limit = Duration::from_millis(600);
        let started = Instant::now();
        let report = super::probe((Ipv4Addr::LOCALHOST, port).into(), started + limit);
        let elapsed = started.elapsed();
        assert_eq!(report.detail, Detail::Timeout);
        assert!(elapsed < TIMEOUT, "{elapsed:?}");
    }

    #[test]
    fn silence_is_a_timeout_after_two_attempts() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target = socket.local_addr().unwrap();
        let started = Instant::now();
        let report = probe(target);
        assert_eq!(report.result, ProbeResult::NoAnswer);
        assert_eq!(report.detail, Detail::Timeout);
        let elapsed = started.elapsed();
        assert!(elapsed >= TIMEOUT * UDP_ATTEMPTS, "{elapsed:?}");
        assert!(elapsed < TIMEOUT * (UDP_ATTEMPTS + 1), "{elapsed:?}");
        // Exactly two queries were sent, with different IDs.
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut buffer = [0u8; 512];
        let mut ids = Vec::new();
        while let Ok(length) = socket.recv(&mut buffer) {
            ids.push(id_of(&buffer[..length]));
        }
        assert_eq!(ids.len(), 2);
    }

    #[test]
    fn a_closed_port_is_a_network_error_or_timeout_not_a_verdict() {
        // Bind and drop to get a port that is very likely closed.
        let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap();
        let report = probe(target);
        assert_eq!(report.result, ProbeResult::NoAnswer);
        assert!(!matches!(report.detail, Detail::Answer(_)));
    }

    #[test]
    fn a_truncated_answer_is_retried_over_tcp() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        // UDP and TCP on the same port, like a real resolver.
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
        thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            let (length, peer) = udp.recv_from(&mut buffer).unwrap();
            let mut truncated = response(&buffer[..length], Rcode::NOERROR, &[], false);
            truncated[2] |= 0x02; // TC
            udp.send_to(&truncated, peer).unwrap();
        });
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut prefix = [0u8; 2];
            stream.read_exact(&mut prefix).unwrap();
            let mut query = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
            stream.read_exact(&mut query).unwrap();
            let answer = response(&query, Rcode::REFUSED, &[18], false);
            let length = u16::try_from(answer.len()).unwrap();
            stream.write_all(&length.to_be_bytes()).unwrap();
            stream.write_all(&answer).unwrap();
        });
        let report = probe((Ipv4Addr::LOCALHOST, port).into());
        assert_eq!(report.result, ProbeResult::NotServing);
        assert_eq!(
            report.detail,
            Detail::Answer(Answer {
                rcode: "REFUSED".to_owned(),
                answers: 0,
                extended_errors: vec![18],
                transport: "tcp",
            })
        );
    }

    #[test]
    fn a_tcp_answer_that_lies_about_its_length_is_no_answer() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
        thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            let (length, peer) = udp.recv_from(&mut buffer).unwrap();
            let mut truncated = response(&buffer[..length], Rcode::NOERROR, &[], false);
            truncated[2] |= 0x02;
            udp.send_to(&truncated, peer).unwrap();
        });
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // Promise 65,535 bytes, send three, close.
            stream.write_all(&[0xff, 0xff, 1, 2, 3]).unwrap();
        });
        let report = probe((Ipv4Addr::LOCALHOST, port).into());
        assert_eq!(report.result, ProbeResult::NoAnswer);
    }

    /// A server that says "truncated" over UDP and then behaves as `tcp`
    /// says over TCP.
    fn truncating_server(tcp: impl FnOnce(TcpStream) + Send + 'static) -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
        thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            let (length, peer) = udp.recv_from(&mut buffer).unwrap();
            let mut truncated = response(&buffer[..length], Rcode::NOERROR, &[], false);
            truncated[2] |= 0x02;
            udp.send_to(&truncated, peer).unwrap();
        });
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            tcp(stream);
        });
        (Ipv4Addr::LOCALHOST, port).into()
    }

    #[test]
    fn a_tcp_answer_sent_one_byte_at_a_time_cannot_stall_the_probe() {
        // Each byte arrives well inside the per-read timeout, so only a
        // limit on the whole exchange stops this.
        let target = truncating_server(|mut stream| {
            let _ = stream.write_all(&[0x04, 0x00]);
            for _ in 0..12 {
                thread::sleep(Duration::from_secs(1));
                if stream.write_all(&[0]).is_err() {
                    return;
                }
            }
        });
        let started = Instant::now();
        let report = probe(target);
        assert_eq!(report.result, ProbeResult::NoAnswer);
        assert!(
            started.elapsed() < TIMEOUT + Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn odd_tcp_answers_are_no_answer() {
        let cases: [fn(TcpStream); 4] = [
            // Closes at once.
            |stream| drop(stream),
            // A length of zero.
            |mut stream| {
                let _ = stream.write_all(&[0, 0]);
            },
            // Half a length prefix.
            |mut stream| {
                let _ = stream.write_all(&[0]);
            },
            // A full message that is not DNS.
            |mut stream| {
                let _ = stream.write_all(&[0, 4, b'h', b'e', b'y', b'!']);
            },
        ];
        for (index, tcp) in cases.into_iter().enumerate() {
            let report = probe(truncating_server(tcp));
            assert_eq!(report.result, ProbeResult::NoAnswer, "case {index}");
        }
    }

    #[test]
    fn parse_response_rejects_what_it_should() {
        let query = build_query(7).unwrap();
        let good = response(&query, Rcode::NOERROR, &[], true);
        assert!(parse_response(7, &good).is_ok());
        assert_eq!(parse_response(8, &good), Err(Rejected::WrongId));
        assert_eq!(parse_response(7, &query), Err(Rejected::NotAResponse));
        assert_eq!(parse_response(7, &[]), Err(Rejected::Malformed));
        assert_eq!(parse_response(7, &good[..5]), Err(Rejected::Malformed));
        // Header only, with QR set and no question.
        let mut header_only = good[..12].to_vec();
        header_only[4..12].fill(0);
        assert_eq!(
            parse_response(7, &header_only),
            Err(Rejected::WrongQuestion)
        );
        // Cut anywhere, it never panics.
        for cut in 0..good.len() {
            let _ = parse_response(7, &good[..cut]);
        }
        // The name is compared ignoring case (resolvers may echo 0x20 case).
        let mut upper = good.clone();
        upper[13] = b'E';
        assert!(parse_response(7, &upper).is_ok());
    }

    /// A response to a TXT query carrying the given records, each a list of
    /// character strings.
    fn txt_response(query: &[u8], rcode: Rcode, records: &[&[&[u8]]]) -> Vec<u8> {
        let query = Message::from_octets(query).unwrap();
        let name =
            Name::<Vec<u8>>::from_str(&query.sole_question().unwrap().qname().to_string()).unwrap();
        let mut answer = MessageBuilder::new_vec()
            .start_answer(&query, rcode)
            .unwrap();
        for strings in records {
            let mut builder = domain::rdata::rfc1035::TxtBuilder::<Vec<u8>>::new();
            for string in *strings {
                builder
                    .append_charstr(
                        domain::base::CharStr::from_octets(*string)
                            .as_ref()
                            .unwrap(),
                    )
                    .unwrap();
            }
            answer
                .push((name.clone(), 60, builder.finish().unwrap()))
                .unwrap();
        }
        answer.finish()
    }

    #[test]
    fn a_txt_lookup_returns_the_text_of_each_record() {
        let target = udp_server(1, |q| {
            vec![txt_response(
                q,
                Rcode::NOERROR,
                &[&[b"ns", b"192.0.2.77"], &[b"do53-udp"]],
            )]
        });
        assert_eq!(
            lookup_txt(target, "whoami.example.net"),
            TxtOutcome::Records(vec!["ns 192.0.2.77".to_owned(), "do53-udp".to_owned()])
        );
    }

    #[test]
    fn a_txt_lookup_tells_a_clear_no_from_a_failure() {
        for (rcode, expected) in [
            (Rcode::NXDOMAIN, TxtOutcome::Absent),
            (Rcode::NOERROR, TxtOutcome::Absent),
            (Rcode::SERVFAIL, TxtOutcome::Unusable),
            (Rcode::REFUSED, TxtOutcome::Unusable),
            (Rcode::NOTIMP, TxtOutcome::Unusable),
        ] {
            let target = udp_server(1, move |q| vec![txt_response(q, rcode, &[])]);
            assert_eq!(
                lookup_txt(target, "marker.example.net"),
                expected,
                "{rcode}"
            );
        }
        // Records that come with an error code are not an answer.
        let target = udp_server(1, |q| {
            vec![txt_response(q, Rcode::SERVFAIL, &[&[b"do53-udp"]])]
        });
        assert_eq!(
            lookup_txt(target, "marker.example.net"),
            TxtOutcome::Unusable
        );
    }

    #[test]
    fn txt_answers_are_bounded_and_never_panic() {
        let query = build_query_for(9, "marker.example.net", Rtype::TXT).unwrap();
        let long = [b'a'; 255];
        let strings: [&[u8]; 3] = [&long, &long, &long];
        let many: Vec<&[&[u8]]> = vec![&strings; 12];
        let bytes = txt_response(&query, Rcode::NOERROR, &many);
        let parsed = parse_response_for(9, "marker.example.net", Rtype::TXT, &bytes).unwrap();
        assert_eq!(parsed.texts.len(), MAX_TXT_RECORDS);
        assert!(parsed.texts.iter().all(|t| t.len() <= MAX_TXT_BYTES));
        // Not valid UTF-8, and terminal escapes: kept as text, never trusted.
        let odd = txt_response(&query, Rcode::NOERROR, &[&[b"\xff\xfe\x1b[31m"]]);
        let parsed = parse_response_for(9, "marker.example.net", Rtype::TXT, &odd).unwrap();
        assert_eq!(parsed.texts.len(), 1);
        // The same bytes are not an answer to the A probe.
        assert_eq!(parse_response(9, &bytes), Err(Rejected::WrongQuestion));
        for cut in 0..bytes.len() {
            let _ = parse_response_for(9, "marker.example.net", Rtype::TXT, &bytes[..cut]);
        }
        // An answer count that promises more records than there are.
        let mut lying = txt_response(&query, Rcode::NOERROR, &[&[b"one"]]);
        lying[7] = 200;
        let parsed = parse_response_for(9, "marker.example.net", Rtype::TXT, &lying).unwrap();
        assert_eq!(parsed.texts, ["one"]);
    }

    #[test]
    fn answers_to_a_different_question_are_rejected() {
        let query = build_query(7).unwrap();
        let good = response(&query, Rcode::NOERROR, &[], true);
        assert!(parse_response(7, &good).is_ok());
        // Offsets in the fixed layout: 12 header bytes, then the name
        // (13 bytes), the type (2) and the class (2).
        let qtype_at = 12 + 13;
        let qclass_at = qtype_at + 2;

        let mut other_type = good.clone();
        other_type[qtype_at + 1] = 28; // AAAA
        assert_eq!(parse_response(7, &other_type), Err(Rejected::WrongQuestion));

        let mut chaos = good.clone();
        chaos[qclass_at + 1] = 3; // CH
        assert_eq!(parse_response(7, &chaos), Err(Rejected::WrongQuestion));

        let mut other_name = good.clone();
        other_name[13] = b'f'; // fxample.com
        assert_eq!(parse_response(7, &other_name), Err(Rejected::WrongQuestion));

        // A question count of zero, and of two with only one present.
        for count in [0u8, 2] {
            let mut odd = good.clone();
            odd[5] = count;
            assert!(parse_response(7, &odd).is_err(), "qdcount {count}");
        }

        // The right question asked of the TXT parser is the wrong question.
        assert_eq!(
            parse_response_for(7, PROBE_NAME, Rtype::TXT, &good),
            Err(Rejected::WrongQuestion)
        );
        // A trailing dot names the same thing.
        assert!(parse_response_for(7, "example.com.", Rtype::A, &good).is_ok());
    }

    #[test]
    fn txt_records_among_other_records_are_found() {
        let query = build_query_for(9, "marker.example.net", Rtype::TXT).unwrap();
        let message = Message::from_octets(query.as_slice()).unwrap();
        let name = Name::<Vec<u8>>::from_str("marker.example.net").unwrap();
        let target = Name::<Vec<u8>>::from_str("real.example.net").unwrap();
        let mut answer = MessageBuilder::new_vec()
            .start_answer(&message, Rcode::NOERROR)
            .unwrap();
        // An alias first, then an address, then the text, then empty text.
        answer
            .push((name.clone(), 60, domain::rdata::Cname::new(target.clone())))
            .unwrap();
        answer
            .push((
                target.clone(),
                60,
                domain::rdata::A::new(Ipv4Addr::new(192, 0, 2, 1)),
            ))
            .unwrap();
        let mut text = domain::rdata::rfc1035::TxtBuilder::<Vec<u8>>::new();
        text.append_charstr(
            domain::base::CharStr::from_octets(b"do53-udp".as_slice())
                .as_ref()
                .unwrap(),
        )
        .unwrap();
        answer
            .push((target.clone(), 60, text.finish().unwrap()))
            .unwrap();
        let mut empty = domain::rdata::rfc1035::TxtBuilder::<Vec<u8>>::new();
        empty
            .append_charstr(
                domain::base::CharStr::from_octets(b"".as_slice())
                    .as_ref()
                    .unwrap(),
            )
            .unwrap();
        answer.push((target, 60, empty.finish().unwrap())).unwrap();
        let bytes = answer.finish();

        let parsed = parse_response_for(9, "marker.example.net", Rtype::TXT, &bytes).unwrap();
        assert_eq!(parsed.texts, ["do53-udp", ""]);
        assert_eq!(
            txt_outcome(&parsed),
            TxtOutcome::Records(parsed.texts.clone())
        );
    }

    #[test]
    fn a_compression_loop_in_an_answer_ends_cleanly() {
        let query = build_query_for(9, "marker.example.net", Rtype::TXT).unwrap();
        let mut bytes = query.clone();
        bytes[2] |= 0x80; // a response
        bytes[7] = 1; // one answer
        bytes[11] = 0; // no additional record
        // Drop the OPT record (11 bytes) and append an answer whose owner
        // name is a pointer to itself.
        bytes.truncate(bytes.len() - 11);
        let at = bytes.len();
        let pointer = 0xc000u16 | u16::try_from(at).unwrap();
        bytes.extend_from_slice(&pointer.to_be_bytes());
        bytes.extend_from_slice(&[0, 16, 0, 1, 0, 0, 0, 60, 0, 4, 3, b'a', b'b', b'c']);
        let parsed = parse_response_for(9, "marker.example.net", Rtype::TXT, &bytes).unwrap();
        // The record is unreadable; nothing is taken from it.
        assert!(parsed.texts.is_empty());
        assert_eq!(txt_outcome(&parsed), TxtOutcome::Absent);
    }

    #[test]
    fn many_extended_errors_are_capped() {
        let query = build_query(7).unwrap();
        let codes: Vec<u16> = (0..40).collect();
        let bytes = response(&query, Rcode::REFUSED, &codes, false);
        let parsed = parse_response(7, &bytes).unwrap();
        assert_eq!(parsed.extended_errors.len(), MAX_EXTENDED_ERRORS);
    }

    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// Arbitrary bytes are never an answer and never a panic.
        #[test]
        fn random_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            let _ = parse_response(0x1234, &bytes);
            let _ = parse_response_for(0x1234, "marker.example.net", Rtype::TXT, &bytes);
        }

        /// A valid answer with bytes changed parses or is rejected, never
        /// panics, and stays inside the limits.
        #[test]
        fn damaged_answers_never_panic(
            edits in proptest::collection::vec((any::<proptest::sample::Index>(), any::<u8>()), 1..8),
            cut in any::<proptest::sample::Index>(),
        ) {
            let query = build_query_for(7, "marker.example.net", Rtype::TXT).unwrap();
            let strings: [&[u8]; 2] = [b"ns", b"192.0.2.77"];
            let mut bytes = txt_response(&query, Rcode::NOERROR, &[&strings, &strings]);
            for (index, value) in edits {
                let at = index.index(bytes.len());
                bytes[at] = value;
            }
            bytes.truncate(cut.index(bytes.len() + 1));
            if let Ok(parsed) = parse_response_for(7, "marker.example.net", Rtype::TXT, &bytes) {
                prop_assert!(parsed.texts.len() <= MAX_TXT_RECORDS);
                prop_assert!(parsed.texts.iter().all(|t| t.len() <= MAX_TXT_BYTES * 3));
                prop_assert!(parsed.extended_errors.len() <= MAX_EXTENDED_ERRORS);
                let _ = classify(&parsed);
                let _ = txt_outcome(&parsed);
            }
        }
    }
}
