//! Foundation of the University DLP agent (ТЗ 2.1, 7.4).
//!
//! Everything here is shared by the other crates of the agent:
//!
//! * [`dpapi`] — secrets and caches on disk are kept under the data protection of the computer;
//! * [`queue`] — the durable, bounded, encrypted queue of events (AG-04, AG-05), with events of
//!   self-protection sent out of turn (SP-04);
//! * [`http`] — the one way the agent talks to its server: HTTPS, trust in the certificate authority
//!   of the installation, a client certificate once the agent has one (AG-03);
//! * [`texts`], [`notice`] — what the person at the computer is told, in Russian, Kazakh or English
//!   (AG-09);
//! * [`intercept`] — the interface between the policy logic and the mechanisms that watch and stop
//!   operations (AR-03): stage 1 implements it with the standard mechanisms of Windows, stage 2 may put
//!   a kernel driver behind the same traits without touching the policy logic;
//! * [`content`] — what the channels ask of the analysis of content;
//! * [`policy`], [`json`], [`clock`], [`stop`], [`fsx`], [`session`], [`identity`], [`logging`] — small shared tools.
//!
//! The files the agent keeps are those of the C# agent it replaces (`agent-windows`), byte for byte: an
//! upgraded computer keeps its registration, its certificate, its queue and its cached policies.

pub mod approvals;
pub mod bulk;
pub mod clock;
pub mod content;
pub mod dpapi;
pub mod fsx;
pub mod http;
pub mod identity;
pub mod intercept;
pub mod json;
pub mod logging;
pub mod look;
pub mod notice;
pub mod policy;
pub mod queue;
pub mod session;
pub mod stop;
pub mod texts;

use std::sync::Arc;

use serde_json::Value;

/// How any part of the agent reports an event: its type («file.inspected»), its details and, when the
/// default of the type does not fit, its priority (see [`queue::default_priority`]).
pub type Emit = Arc<dyn Fn(&str, Value, Option<i32>) + Send + Sync>;

/// The version of the agent as the server sees it.
pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The name of the Windows service of the agent and of its watchdog (SP-02).
pub const SERVICE_NAME: &str = "UniversityDlpAgent";
pub const GUARD_SERVICE_NAME: &str = "UniversityDlpGuard";
