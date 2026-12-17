//! Partition-aware storage over replica groups.
//!
//! * [`reader`]: per-group read traits (`GroupScanner`, `GroupGraphReader`) and their requests.
//! * [`pins`]: retained MVCC views so multi-page reads stay on one cut.
//! * [`scan`]: pruned, merged prefix scans with stable [`crate::types::PrefixCursor`]s.
//! * [`traversal`]: frontier expansion batched by destination group.
//! * [`local`]: groups backed by in-process storage engines.

pub mod commit;
pub mod local;
pub mod pins;
pub mod reader;
pub mod scan;
pub mod traversal;
