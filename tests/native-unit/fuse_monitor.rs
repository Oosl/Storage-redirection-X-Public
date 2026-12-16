use super::*;

#[test]
fn fuse_create_dedup_keeps_different_executor_tasks() {
    let first = RequesterIdentity {
        uid: 10123,
        pid: 42,
        start_time: 55,
        ..Default::default()
    };
    let second = RequesterIdentity {
        pid: 43,
        ..first.clone()
    };
    let path = "/storage/emulated/0/Download/task-dedup";
    assert!(!should_skip_duplicate_monitor_create(
        "test.app",
        path,
        path,
        Some(&first)
    ));
    assert!(!should_skip_duplicate_monitor_create(
        "test.app",
        path,
        path,
        Some(&second)
    ));
    assert!(should_skip_duplicate_monitor_create(
        "test.app",
        path,
        path,
        Some(&first)
    ));
}

#[test]
fn denied_fuse_operations_keep_the_executor_and_actual_failure() {
    let policy = RedirectPolicy::new(FuseRedirectConfig {
        package_name: "test.host".into(),
        app_pid: 0,
        app_start_time_ticks: None,
        uid: 10123,
        app_data_dir: "/data/user/0/test.host".into(),
        redirect_target: "/storage/emulated/0".into(),
        mount_root: None,
        real_root_override: None,
        is_file_monitor_enabled: true,
        is_fuse_fix_enabled: true,
        allowed_real_paths: vec![],
        excluded_real_paths: vec![],
        sandboxed_paths: vec![],
        read_only_paths: vec![],
        path_mappings: vec![],
        is_mapping_mode_only: false,
        is_monitor_only: true,
        is_passthrough_host: true,
        namespace_policy_only: false,
    })
    .unwrap();
    let backend = BackendPath {
        rel: "Download/boundary-test".into(),
        path: "/data/media/0/Download/boundary-test".into(),
        is_read_only: true,
        is_shared_public_backend: true,
        is_app_private_backend: false,
    };
    for uid in [0, 2000, 10123] {
        let identity = RequesterIdentity {
            native: "复制+worker|ret=0\n%7C".into(),
            ..RequesterIdentity::unresolved(uid, 42)
        };
        let line = policy
            .monitor_read_only_deny_line(
                "open:write",
                &backend,
                None,
                libc::EACCES,
                Some(&identity),
            )
            .unwrap();
        let (label, method, reliability) = identity.monitor_identity();
        assert_eq!(
            line.split('|').nth(2),
            Some(crate::platform::log_fields::encode(label).as_ref())
        );
        assert_eq!(
            line.split('|').nth(1),
            Some(crate::platform::log_fields::encode(&identity.native).as_ref())
        );
        assert!(!line.contains(['\r', '\n']));
        for field in [
            "ret=-1".to_owned(),
            "errno=13".to_owned(),
            format!("identify_method={method}"),
            format!("identify_reliability={reliability}"),
            format!("caller_uid={uid}"),
            "caller_pid=42".to_owned(),
            "deny_reason=read_only_rule".to_owned(),
        ] {
            assert!(line.split('|').any(|value| value == field), "{line}");
        }
    }
}

fn make_test_policy_config(
    package_name: &str,
    uid: i32,
    is_monitor_only: bool,
    is_mapping_mode_only: bool,
    is_fuse_fix_enabled: bool,
) -> FuseRedirectConfig {
    FuseRedirectConfig {
        package_name: package_name.into(),
        app_pid: 0,
        app_start_time_ticks: None,
        uid,
        app_data_dir: format!("/data/user/0/{package_name}"),
        redirect_target: "/storage/emulated/0".into(),
        mount_root: Some("/storage/emulated".into()),
        real_root_override: None,
        is_file_monitor_enabled: is_monitor_only,
        is_fuse_fix_enabled,
        allowed_real_paths: vec![],
        excluded_real_paths: vec![],
        sandboxed_paths: vec![],
        read_only_paths: vec![],
        path_mappings: vec![],
        is_mapping_mode_only,
        is_monitor_only,
        is_passthrough_host: false,
        namespace_policy_only: false,
    }
}

#[test]
fn monitor_only_and_mapping_only_block_foreign_private_and_zero_width_paths() {
    let configs = [
        // monitor_only（file_monitor_enabled=true 时未配置应用的共享宿主形态）
        make_test_policy_config("com.example.self", 10564, true, false, true),
        // mapping_mode_only 且 is_mapping_root_passthrough == true（redirect_root == real_root）
        make_test_policy_config("com.example.self", 10564, false, true, true),
    ];

    let blocked_rels = [
        "0/Android/data/com.oplus.camera",
        "0/Android/obb/com.oplus.camera",
        "0/Android/DATA/com.oplus.camera",
        "0/android/data/com.oplus.camera",
        "0/Android/data/com.oplu\u{017F}.camera",
        "0/Android/\u{200B}data",
        "0/Android/\u{200D}data",
        "0/\u{200D}Android/data",
        "0/Android/data\u{200D}",
        "0/Android/d\u{200D}ata",
        "0/Android/\u{00AD}data",
        "0/Android/\u{FEFF}data",
        "0/Android/\u{200D}obb",
        "0/Android/\u{200D}data/com.oplus.camera",
        "0/Android/data/\u{200D}com.oplus.camera",
        "0/Android/data/com.oplus.camera\u{200D}",
        "0/Android/\u{200D}obb/com.oplus.camera",
        "0/Android/\u{200D}data/com.example.self",
    ];
    let allowed_rels = [
        "0/Android/data",
        "0/Android/obb",
        "0/Android/data/com.example.self",
        "0/Android/obb/com.example.self",
        "0/Android/data/com.example.self/files/\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}.jpg",
        "0/Android/media/com.other.app/photo.jpg",
    ];

    for config in configs {
        let policy = RedirectPolicy::new(config).unwrap();
        for rel in blocked_rels {
            assert!(
                policy
                    .backend_for_relative(rel, OperationKind::Read)
                    .is_none(),
                "expected ENOENT for {rel} (monitor_only={} mapping_only={})",
                policy.is_monitor_only,
                policy.is_mapping_mode_only
            );
        }
        for rel in allowed_rels {
            assert!(
                policy
                    .backend_for_relative(rel, OperationKind::Read)
                    .is_some(),
                "expected accessible for {rel} (monitor_only={} mapping_only={})",
                policy.is_monitor_only,
                policy.is_mapping_mode_only
            );
        }
        assert!(policy.should_deny_bare_private_root_dir_access("0/Android/data"));
        assert!(policy.should_deny_bare_private_root_dir_access("0/Android/obb"));
        assert!(!policy.should_deny_bare_private_root_dir_access("0/Android/media"));
        assert!(!policy.should_deny_bare_private_root_dir_access("0/Download"));
    }
}

#[test]
fn explicit_private_rule_allows_clean_path_but_still_blocks_zero_width_spoof() {
    let mut config = make_test_policy_config("com.example.self", 10564, false, true, true);
    config.allowed_real_paths = vec!["Android/data/com.other.allowed".into()];
    let policy = RedirectPolicy::new(config).unwrap();

    assert!(
        policy
            .backend_for_relative("0/Android/data/com.other.allowed", OperationKind::Read)
            .is_some()
    );
    assert!(
        policy
            .backend_for_relative(
                "0/Android/\u{200D}data/com.other.allowed",
                OperationKind::Read
            )
            .is_none()
    );
    assert!(
        policy
            .backend_for_relative("0/Android/data/com.other.blocked", OperationKind::Read)
            .is_none()
    );
    assert!(!policy.should_deny_bare_private_root_dir_access("0/Android/data"));
}

#[test]
fn view_lifted_children_route_uniformly_never_short_circuits_android_private_dirs() {
    let policy = RedirectPolicy::new(make_test_policy_config(
        "com.example.self",
        10564,
        false,
        true,
        true,
    ))
    .unwrap();
    assert!(policy.view_lifted);
    for parent in [
        "0/Android",
        "0/Android/data",
        "0/Android/obb",
        "0/android/DATA",
        "0/Android/\u{200D}data",
    ] {
        assert!(
            !policy.children_route_uniformly(parent),
            "children_route_uniformly must be false for {parent}"
        );
    }
    assert!(policy.children_route_uniformly("0/Download"));
}

#[test]
fn system_fallback_and_write_delegate_keep_full_private_visibility() {
    let app_policy = RedirectPolicy::new(make_test_policy_config(
        "com.example.self",
        10564,
        true,
        false,
        true,
    ))
    .unwrap();
    let system_fallback = app_policy.copied_as_system_fallback();
    assert!(
        system_fallback
            .backend_for_relative("0/Android/data/com.oplus.camera", OperationKind::Read)
            .is_some()
    );
    assert!(!system_fallback.should_deny_bare_private_root_dir_access("0/Android/data"));

    let delegate_policy = RedirectPolicy::new(make_test_policy_config(
        "com.android.providers.media.module",
        10303,
        true,
        false,
        true,
    ))
    .unwrap();
    assert!(
        delegate_policy
            .backend_for_relative("0/Android/data/com.oplus.camera", OperationKind::Read)
            .is_some()
    );
    assert!(!delegate_policy.should_deny_bare_private_root_dir_access("0/Android/data"));

    let mut root_cfg = make_test_policy_config("srx_daemon", 0, false, false, true);
    root_cfg.is_passthrough_host = true;
    let root_policy = RedirectPolicy::new(root_cfg).unwrap();
    assert!(
        root_policy
            .backend_for_relative("0/Android/data/com.oplus.camera", OperationKind::Read)
            .is_some()
    );
}

#[test]
fn fuse_redirect_config_serde_defaults_fuse_fix_enabled_and_changes_fingerprint() {
    let mut cfg = make_test_policy_config("com.example.self", 10564, true, false, true);
    let fp_enabled = super::super::config::fuse_config_policy_fingerprint(&cfg);
    cfg.is_fuse_fix_enabled = false;
    let fp_disabled = super::super::config::fuse_config_policy_fingerprint(&cfg);
    assert_ne!(fp_enabled, fp_disabled);

    let mut json_val = serde_json::to_value(&cfg).unwrap();
    json_val
        .as_object_mut()
        .unwrap()
        .remove("is_fuse_fix_enabled");
    let decoded: FuseRedirectConfig = serde_json::from_value(json_val).unwrap();
    assert!(decoded.is_fuse_fix_enabled);
}
