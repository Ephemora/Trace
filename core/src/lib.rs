//! EPHEMORA TRACE core: local-first vulnerability intelligence engine.

pub mod advisor;
pub mod aipack;
pub mod api;
pub mod cvss;
pub mod cve;
pub mod db;
pub mod engine;
pub mod evidence;
pub mod exposure;
pub mod log;
pub mod machine;
pub mod mcp;
pub mod util;
pub mod feed;
pub mod findings;
pub mod fixers;
pub mod manifests;
pub mod models;
pub mod projects;
pub mod reports;
pub mod scan;
pub mod scanners;
pub mod sources;
pub mod tray;
pub mod version;
pub mod watchlists;
