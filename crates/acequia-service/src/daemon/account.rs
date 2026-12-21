//! The posture reports the coordinator asks for, collected on this host
//! and sent over the session while it runs ([`acequia_tunnel::posture`]).
//! Admin calls and notices are relayed by the tunnel core
//! ([`acequia_tunnel::account`]).

pub(super) use acequia_tunnel::posture::report_posture;
