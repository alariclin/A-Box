//! Leg4: health.rs mount (SNI scoring / vnStat quota / diagnostics /
//! health gate / speed stats). main.rs is untouched; the module's
//! embedded unit tests run through this harness, same #[path]
//! pattern as tests/menu_leg3.rs.
#[allow(dead_code)]
#[path = "../src/domain.rs"]
mod domain;
#[allow(dead_code)]
#[path = "../src/health.rs"]
mod health;
#[allow(dead_code)]
#[path = "../src/safe_open.rs"]
mod safe_open;
