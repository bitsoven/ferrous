//! Wire DTOs shared with `Backend` implementations. JSON is camelCase.

mod auth;
mod clients;
mod devices;
mod dhcp;
mod encryption;
mod guardian;
mod lists;
mod rewrites_safety;
mod rules;
mod services;
mod status_update;
mod wireguard;

pub use auth::*;
pub use clients::*;
pub use devices::*;
pub use dhcp::*;
pub use encryption::*;
pub use guardian::*;
pub use lists::*;
pub use rewrites_safety::*;
pub use rules::*;
pub use services::*;
pub use status_update::*;
pub use wireguard::*;
