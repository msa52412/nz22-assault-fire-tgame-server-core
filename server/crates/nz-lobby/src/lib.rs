//! 大厅连接面：GEO/Zone 双端口监听、TPDU 握手、原生信封、应用分派、房间会话与本地开局意图。

pub mod connection;
pub mod intent;
pub mod local_match;
pub mod rooms;
pub mod server;

pub use intent::TravelIntents;
pub use rooms::HostMapLoader;

pub use packets::balance_notification;
pub use server::{start, LobbyServer, LobbyStart};

pub use nz_services::packets;
