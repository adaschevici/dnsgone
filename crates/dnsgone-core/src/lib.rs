//! Data and logic behind `dnsgone`.
//!
//! This crate does no I/O and never reads the clock, so it behaves the same
//! in a native binary, in tests and on `wasm32-unknown-unknown`. Callers pass
//! in "today" and whatever they observed.

pub mod classify;
pub mod dataset;
pub mod date;
pub mod extract;
pub mod scan;
pub mod verdict;

pub use classify::Confidence;
pub use dataset::{
    Dataset, DatasetError, Egress, Marker, Operator, OperatorStatus, Phase, Prefix, Source,
    SourceKind, Withdrawal, WithdrawalStatus,
};
pub use date::{Date, DateError};
pub use extract::{MatchKind, Matcher};
pub use scan::{FileScan, Finding, scan_text};
pub use verdict::{
    Assessment, Evidence, ForwarderObservation, ProbeObservation, ProbeResult, Upstream, Verdict,
    assess,
};
