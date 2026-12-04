//! The suite on a Turso store logged to an in-memory bucket. After each case
//! the log is restored onto an empty disk and must reproduce the database
//! exactly, audit chains included.

use gantry_meta_tests::fixtures;

gantry_meta_tests::suite!(fixtures::turso_bucket, after = fixtures::restore_matches);
