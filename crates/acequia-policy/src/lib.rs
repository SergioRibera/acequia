//! Access policy in [Cedar](https://www.cedarpolicy.com), compiled by the
//! coordinator into what each node receives: the peers it may reach and the
//! inbound rules it enforces.
//!
//! Policies use the schema in `schema.cedarschema`: devices `connect` to
//! devices, and users, groups and organizations are their ancestors.
//! Protocol and ports are policy annotations:
//!
//! ```cedar
//! @protocol("tcp")
//! @ports("22, 8000-8100")
//! permit (
//!     principal in Acequia::Group::"<org>/<devs>",
//!     action == Acequia::Action::"connect",
//!     resource in Acequia::Group::"<org>/<servers>"
//! );
//! ```
//!
//! Without annotations a permit allows any protocol and port. A `forbid`
//! takes no annotations and blocks the pair entirely.

mod compiler;
mod directory;
mod policy;

pub use compiler::{Change, Compiler};
pub use directory::{Directory, DirectoryError};
pub use policy::{CompileError, NodeView, Policy, PolicyError};
