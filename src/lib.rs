//! Code Buster is a repository-aware static analyzer for AI-assisted development.
//!
//! Most users should install and run the `cb` command-line application:
//!
//! ```text
//! cargo install code-buster --locked
//! cb summary
//! ```
//!
//! See the [Code Buster documentation](https://toolbunker.dev/codebuster/docs/)
//! for installation, configuration, commands, and rule documentation.

#![warn(missing_docs)]

mod app;
mod engine;
mod graph;
mod languages;
mod model;
mod reporting;
mod rules;

use engine::{
    analysis_cache, analysis_engine, discovery, finding_controls, repository_defaults,
    semantic_diff, source_analysis_context,
};
use graph::{
    architecture as architecture_graph, dead_analysis, dependency as dependency_graph,
    export_analysis,
};
use languages::{
    cpp::rules as cpp_rules,
    csharp::rules as csharp_rules,
    css::rules as css_rules,
    dart::{
        analyzer_config as dart_analyzer_config, core as dart_core_rules,
        flutter_build as dart_flutter_build, lifecycle as dart_lifecycle,
        model_contracts as dart_model_contracts, model_duplication as dart_model_duplication,
        mvvm as dart_mvvm_rules, null_assertion as dart_null_assertion, oop as dart_oop_rules,
        package_cycle as dart_package_cycle, performance as dart_performance,
        reliability as dart_reliability, security as dart_security,
    },
    functions as function_sources,
    go::rules as go_rules,
    html::rules as html_rules,
    java::rules as java_rules,
    lua::rules as lua_rules,
    mojo::rules as mojo_rules,
    nim::rules as nim_rules,
    python::rules as python_rules,
    rust::rules as rust_rules,
    shell::rules as shell_rules,
    sql::rules as sql_rules,
    typescript::rules as typescript_rules,
    wren::rules as wren_rules,
};
use model::{config, findings, options};
use reporting::write_target;
use reporting::{report, sarif_ingestion};
use rules::{
    advanced_duplication, ai_security as ai_security_rules, cargo as cargo_rules,
    catalog as rule_catalog, clean_code as clean_code_rules, complexity, constant_arguments,
    diff_quality as diff_quality_rules, duplication, feature_flags,
    frameworks::{
        bevy as bevy_rules, fastapi as fastapi_rules, flutter as flutter_quality_rules,
        pixijs as pixijs_rules, react as react_rules, svelte as svelte_rules,
    },
    generated_code_risks, generic as generic_rules, github_actions as github_actions_rules,
    layout as layout_rules, object_soup as object_soup_rules, oop as oop_rules,
    pattern as pattern_rules, regex as regex_rules,
    repository_contracts as repository_contract_rules,
    repository_policy as repository_policy_rules, runtime_bootstrap as runtime_bootstrap_rule,
    sql_inline as sql_inline_rule, structure, trivial_wrappers, ui_consistency,
    yagni as yagni_rules, yagni_call_index, yagni_concentration,
};

use std::ffi::OsString;
use std::process::ExitCode;

/// Runs Code Buster with the supplied command-line arguments.
///
/// The arguments must not include the executable name. The returned exit code
/// is the status produced by the selected Code Buster command.
///
/// Most applications should invoke the installed `cb` executable instead of
/// using this library entry point directly.
pub fn run(arguments: impl IntoIterator<Item = OsString>) -> ExitCode {
    app::run(arguments)
}
