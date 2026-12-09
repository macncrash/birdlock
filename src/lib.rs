//! Account search over WhatsMyName and Sherlock site lists, plus a case
//! directory that report, page, and doctor read. The library is
//! dependency-free. HTTP goes through the system `curl`.

#![forbid(unsafe_code)]

pub mod case;
pub mod catalog;
pub mod detect;
pub mod doctor;
pub mod dossier;
pub mod export;
pub mod extract;
pub mod http;
pub mod json;
pub mod maigret_check;
pub mod maigret_db;
pub mod maigret_scan;
pub mod ops;
pub mod page;
pub mod query;
pub mod re;
pub mod report;
pub mod scan;
pub mod sha256;
pub mod web;
