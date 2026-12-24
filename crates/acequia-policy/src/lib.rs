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
//!
//! The coordinator binds a policy to a directory once ([`Policy::compiler`])
//! and computes node views from that [`Compiler`]: all of them
//! ([`Compiler::views`]) or, after a change, only the nodes
//! [`Compiler::update`] (or [`Compiler::affected_since`]) lists. The
//! compiler follows the directory in place: a change costs work
//! proportional to the changed entities and their members, not to the
//! directory. Views are computed from each policy's scope over a membership
//! index, asking Cedar only about pairs a `when` / `unless` clause could
//! decide. They hold the same peers and admit the same traffic as evaluating
//! every pair ([`Policy::reference`]); inbound rules name a whole group or
//! organization where that is exact.
//!
//! On top of Cedar, the rule editor's annotations: `@rule`, `@name`,
//! `@description` (metadata), `@enabled("false")` (left out),
//! `@schedule("mon-fri 08:00-20:00 Europe/Madrid")` (active only inside
//! the window at the compiler's instant), `@requires("disk-encrypted")`
//! (only principals whose [`Compliance`] meets it) and `@target`. Devices
//! carry an optional `owner`; the action `use_exit` grants exit nodes. The
//! [`rules`] module turns rules into canonical Cedar and back;
//! [`Compiler::explain`] and [`Compiler::impact`] serve the check-access
//! and review screens.

mod compiler;
mod directory;
mod policy;
mod posture;
mod reference;
pub mod rules;

pub use acequia_core::schedule;
pub use acequia_core::schedule::{
    Schedule, ScheduleError, TimeOfDay, Timestamp, Weekday, WeekdaySet, Zone,
};
pub use compiler::{
    Action, Affected, Change, Compiler, DirectedView, Explanation, Finding, Impact, ImpactOptions,
    NetmapView, OutboundSize, PairChange, ScheduleState, TaggedRule, Verdict,
};
pub use directory::{Directory, DirectoryError, Entity};
pub use policy::{CompileError, NodeView, Policy, PolicyError};
pub use posture::{ClientVersion, Compliance, PostureCheck, PostureError, Requirements};
pub use reference::Reference;
