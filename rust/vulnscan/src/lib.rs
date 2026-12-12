//! Vulnerability heuristics and model triage for the Twin Scan Rust agent.
//!
//! The scanner is a token walker: it recognizes call expressions, string
//! literals, and concatenations. It is not a full parser for any language.

mod model;
mod scan;
mod triage;

pub use model::{complete, ModelCall, Usage};
pub use scan::{scan_source, scan_tree, Finding, Limits, ScanOutput};
pub use triage::{triage, TriageConfig};
