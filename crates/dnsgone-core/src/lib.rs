//! Data and logic behind `dnsgone`.
//!
//! This crate does no I/O and never reads the clock, so it behaves the same
//! in a native binary, in tests and on `wasm32-unknown-unknown`. Callers pass
//! in "today" and whatever they observed.

pub mod dataset;
pub mod date;

pub use dataset::{
    Dataset, DatasetError, Operator, OperatorStatus, Phase, Source, SourceKind, Withdrawal,
    WithdrawalStatus,
};
pub use date::{Date, DateError};
