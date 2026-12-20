//! Shared core of the Freefall Windows and Linux clients.
//!
//! Everything here is OS-neutral and runs on any machine: the wire protocol,
//! the session, the command grammar and event planning, the safety and
//! privacy rules, and fake OS backends. The `freefall-windows` and
//! `freefall-linux` crates add the real capture, accessibility and input
//! backends behind the traits in [`backend`].

pub mod ai_provider;
pub mod backend;
pub mod fakes;
pub mod grounding;
pub mod lines;
pub mod mcp_client;
pub mod media;
pub mod plan;
pub mod privacy;
pub mod protocol;
pub mod runner;
pub mod safety;
pub mod session;
pub mod setup_profile;
pub mod task_executor;
pub mod task_planner;
pub mod tool_orchestrator;
pub mod transport;
pub mod tts;
pub mod voice;

pub use session::{Client, ClientConfig};
