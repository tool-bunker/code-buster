use std::env;
use std::path::Path;
use std::process::Command;

pub(super) fn resolve_pull_request_base(root: &Path) -> Result<String, String> {
    let (targets, description) = pull_request_base_candidates(root)?;
    for target in targets {
        if let Some(merge_base) = git_stdout(root, &["merge-base", "--", "HEAD", &target]) {
            return Ok(merge_base);
        }
    }
    Err(format!(
        "could not resolve the pull-request base{description}; fetch the target branch and its history or use --changed-base <revision>"
    ))
}

fn pull_request_base_candidates(root: &Path) -> Result<(Vec<String>, String), String> {
    match env::var("GITHUB_BASE_REF") {
        Ok(base) if !base.is_empty() => {
            let description = format!(" for GITHUB_BASE_REF {base:?}");
            let branch = base
                .trim()
                .strip_prefix("refs/heads/")
                .unwrap_or(base.trim());
            if branch.is_empty() || branch.starts_with('-') {
                return Err(format!(
                    "invalid pull-request target{description}; use a branch name"
                ));
            }
            let targets = if branch.starts_with("origin/") {
                vec![
                    format!("refs/remotes/{branch}"),
                    format!("refs/heads/{branch}"),
                ]
            } else {
                vec![
                    format!("refs/remotes/origin/{branch}"),
                    format!("refs/heads/{branch}"),
                ]
            };
            return Ok((targets, description));
        }
        Err(env::VarError::NotUnicode(_)) => {
            return Err("GITHUB_BASE_REF must be a UTF-8 branch name".to_owned());
        }
        Ok(_) | Err(env::VarError::NotPresent) => {}
    }
    let mut candidates = Vec::new();
    if let Some(remote_head) = git_stdout(
        root,
        &["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"],
    ) {
        candidates.push(remote_head);
    }
    candidates.extend(
        [
            "refs/remotes/origin/main",
            "refs/remotes/origin/master",
            "refs/heads/main",
            "refs/heads/master",
        ]
        .into_iter()
        .map(str::to_owned),
    );
    Ok((candidates, String::new()))
}

fn git_stdout(root: &Path, arguments: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(arguments)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8(output.stdout).ok()?;
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}
