pub mod advisor;
pub mod agents;
pub mod ask_user;
pub mod balance;
mod certificates;
mod checkpoint_diff;
pub(crate) mod commands;
pub mod config;
pub mod context;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod file_wal;
pub mod final_review;
pub(crate) mod frontmatter;
pub mod local;
mod local_app;
mod local_cli;
pub mod local_runtime;
mod local_ui;
pub mod memory;
pub mod memory_cli;
pub mod memory_tool;
pub mod model_route;
pub mod protocol;
pub mod provider;
pub(crate) mod skill_sources;
pub(crate) mod skill_tool;
pub(crate) mod skills;
pub(crate) mod skills_cli;
pub mod state;
pub(crate) mod text_edit;
mod think;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod tools;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[path = "tools_legacy.rs"]
pub mod tools;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[allow(dead_code)]
mod tools_legacy;
pub mod vision;
pub mod web_fetch;
pub mod web_search;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod workspace_stage;

pub mod app;
pub mod cli;
pub mod ui;

mod clipboard;
mod export;
mod markdown;
pub mod presentation;
mod selection;

pub mod terminal;

pub mod images;
mod input_history;
pub mod interactive;

pub mod screen;

pub mod redaction;
pub mod retained_redaction;

pub mod patch;

pub mod shell_policy;
pub mod task_state;

pub mod instructions;
pub mod sandbox;
pub mod sandbox_cli;

mod artifact_quota;
pub mod artifacts;

mod artifact_tool;

pub mod diagnostics;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod foreground;
mod job_epochs;
mod job_manifest;
mod job_output;
pub mod job_tools;
pub mod jobs;
mod managed_jobs;
pub mod operation_journal;
pub mod operation_receipts;
pub mod session_runtime;

pub(crate) mod eval;
