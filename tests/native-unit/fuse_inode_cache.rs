use super::{
    ATTR_TTL, BackingTable, CachedDirCandidates, DirEntryCandidate, ENTRY_TTL, FuseRedirectFs,
    backing_flags_are_writable,
    config::FuseRedirectConfig,
    dir_candidate_cache_key, open_flags_exclude_passthrough,
    policy::{OperationKind, RedirectPolicy},
};
use fuser::{FileType, FopenFlags};
use std::time::{Duration, Instant};

fn test_fuse_config() -> FuseRedirectConfig {
    FuseRedirectConfig {
        package_name: "test.cache".into(),
        app_pid: 0,
        app_start_time_ticks: None,
        uid: 10123,
        app_data_dir: "/data/user/0/test.cache".into(),
        redirect_target: "/storage/emulated/0".into(),
        mount_root: Some("/storage/emulated/0".into()),
        real_root_override: None,
        is_file_monitor_enabled: false,
        is_fuse_fix_enabled: true,
        allowed_real_paths: vec![],
        excluded_real_paths: vec![],
        sandboxed_paths: vec![],
        read_only_paths: vec![],
        path_mappings: vec![],
        is_mapping_mode_only: false,
        is_monitor_only: false,
        is_passthrough_host: true,
        namespace_policy_only: false,
    }
}

#[test]
fn inode_backend_cache_reroutes_after_policy_and_path_changes() {
    let mut config = test_fuse_config();
    let fs = FuseRedirectFs::new(config.clone()).unwrap();
    let before = RedirectPolicy::new(config.clone()).unwrap();
    let ino = {
        let mut state = fs.state.write().unwrap();
        FuseRedirectFs::ino_for_path_locked(&mut state, "0/Download/probe")
    };
    let backend = fs
        .backend_for_ino(&before, ino, OperationKind::Read)
        .unwrap();
    assert!(std::sync::Arc::ptr_eq(
        &backend,
        &fs.backend_for_ino(&before, ino, OperationKind::Read)
            .unwrap()
    ));
    config.path_mappings = vec![crate::domain::PathMapping::new(
        "/storage/emulated/0/Download/probe".into(),
        "/storage/emulated/0/Pictures/probe".into(),
    )];
    let after = RedirectPolicy::new(config.clone()).unwrap();
    assert_ne!(before.fingerprint, after.fingerprint);
    let resolved = fs
        .backend_for_ino(&after, ino, OperationKind::Read)
        .unwrap();
    assert!(resolved.path.ends_with("Pictures/probe"));
    assert_ne!(backend.path, resolved.path);
    assert!(!std::sync::Arc::ptr_eq(&backend, &resolved));
    assert!(std::sync::Arc::ptr_eq(
        &resolved,
        &fs.backend_for_ino(&after, ino, OperationKind::Read)
            .unwrap()
    ));
    config.uid += 1;
    let mut other_uid = RedirectPolicy::new(config).unwrap();
    // 独立验证 UID 守卫，避免策略指纹变化掩盖跨 UID 的缓存误命中。
    other_uid.fingerprint = after.fingerprint;
    assert!(!std::sync::Arc::ptr_eq(
        &resolved,
        &fs.backend_for_ino(&other_uid, ino, OperationKind::Read)
            .unwrap()
    ));
    let cached = fs
        .backend_for_ino(&after, ino, OperationKind::Read)
        .unwrap();
    let stale_generation = super::backend_overlay::snapshot_generation().wrapping_sub(1);
    fs.state
        .write()
        .unwrap()
        .inode_backends
        .get_mut(&ino.0)
        .unwrap()
        .overlay_generation = stale_generation;
    assert!(!std::sync::Arc::ptr_eq(
        &cached,
        &fs.backend_for_ino(&after, ino, OperationKind::Read)
            .unwrap()
    ));
    fs.state
        .write()
        .unwrap()
        .paths_by_inode
        .insert(ino.0, "0/Download/renamed".into());
    assert_eq!(
        fs.backend_for_ino(&before, ino, OperationKind::Read)
            .unwrap()
            .rel,
        "Download/renamed"
    );
}

#[test]
fn dual_view_cache_settings_disable_attr_ttl_and_keep_cache() {
    assert_eq!(ATTR_TTL, Duration::ZERO);
    assert_eq!(ENTRY_TTL, Duration::ZERO);
    let passthrough_flags = FuseRedirectFs::passthrough_open_flags();
    assert!(passthrough_flags.is_empty());
    assert!(!passthrough_flags.contains(FopenFlags::FOPEN_KEEP_CACHE));
    let fs = FuseRedirectFs::new(test_fuse_config()).unwrap();
    assert_eq!(fs.file_open_flags(), FopenFlags::empty());
}

#[test]
fn backing_table_isolates_read_only_and_writable_handles_per_inode() {
    let mut table = BackingTable::<u32>::default();
    let mut next_id = 0u32;
    let mut register = || {
        next_id += 1;
        Ok(next_id)
    };

    let ro_first = table.acquire((7, 42, false), &mut register).unwrap();
    let ro_second = table.acquire((7, 42, false), &mut register).unwrap();
    assert!(std::sync::Arc::ptr_eq(&ro_first, &ro_second));
    assert_eq!(*ro_first, 1);

    let rw_first = table.acquire((7, 42, true), &mut register).unwrap();
    assert_ne!(*ro_first, *rw_first);
    assert_eq!(*rw_first, 2);
    assert_eq!(table.len(), 2);

    table.release((7, 42, false));
    assert_eq!(table.len(), 2);
    table.release((7, 42, false));
    assert_eq!(table.len(), 1);

    let rw_second = table.acquire((7, 42, true), &mut register).unwrap();
    assert!(std::sync::Arc::ptr_eq(&rw_first, &rw_second));
    table.release((7, 42, true));
    assert_eq!(table.len(), 1);
    table.release((7, 42, true));
    assert_eq!(table.len(), 0);
}

#[test]
fn backing_open_flags_classify_writable_and_append_passthrough_exclusion() {
    assert!(!backing_flags_are_writable(libc::O_RDONLY));
    assert!(!backing_flags_are_writable(libc::O_CREAT | libc::O_RDONLY));
    assert!(!backing_flags_are_writable(libc::O_PATH | libc::O_RDWR));
    assert!(backing_flags_are_writable(libc::O_WRONLY));
    assert!(backing_flags_are_writable(libc::O_RDWR));
    assert!(backing_flags_are_writable(libc::O_CREAT | libc::O_RDWR));

    assert!(!open_flags_exclude_passthrough(libc::O_RDONLY));
    assert!(!open_flags_exclude_passthrough(libc::O_RDWR));
    assert!(!open_flags_exclude_passthrough(
        libc::O_CREAT | libc::O_WRONLY
    ));
    assert!(open_flags_exclude_passthrough(
        libc::O_WRONLY | libc::O_APPEND
    ));
    assert!(open_flags_exclude_passthrough(
        libc::O_RDWR | libc::O_APPEND
    ));
    assert!(open_flags_exclude_passthrough(
        libc::O_CREAT | libc::O_WRONLY | libc::O_APPEND
    ));
}

#[test]
fn dir_candidate_cache_isolates_entries_across_uids_and_policy_fingerprints() {
    let mut cfg_a = test_fuse_config();
    cfg_a.uid = 10564;
    cfg_a.package_name = "com.example.alpha".into();
    let policy_a = RedirectPolicy::new(cfg_a.clone()).unwrap();

    let mut cfg_b = cfg_a.clone();
    cfg_b.uid = 10565;
    cfg_b.package_name = "com.example.beta".into();
    let mut policy_b = RedirectPolicy::new(cfg_b).unwrap();
    // 强制相同 fingerprint，独立验证 UID 隔离维度。
    policy_b.fingerprint = policy_a.fingerprint;

    let mut policy_a_reloaded = policy_a.clone();
    policy_a_reloaded.fingerprint = policy_a.fingerprint.wrapping_add(1);

    let fs = FuseRedirectFs::new(test_fuse_config()).unwrap();
    let rel = "0/Android/data";
    let key_a = dir_candidate_cache_key(&policy_a, rel);
    let key_b = dir_candidate_cache_key(&policy_b, rel);
    let key_a_reloaded = dir_candidate_cache_key(&policy_a_reloaded, rel);

    assert_ne!(key_a, key_b);
    assert_ne!(key_a, key_a_reloaded);

    {
        let mut state = fs.state.write().unwrap();
        state.dir_candidate_cache.insert(
            key_a.clone(),
            CachedDirCandidates {
                created_at: Instant::now(),
                estimated_bytes: 128,
                candidates: vec![DirEntryCandidate {
                    rel: "0/Android/data/com.example.alpha".into(),
                    kind: FileType::Directory,
                    name: "com.example.alpha".into(),
                }],
                sources: Vec::new(),
            },
        );
    }

    let state = fs.state.read().unwrap();
    assert!(state.dir_candidate_cache.contains_key(&key_a));
    assert!(!state.dir_candidate_cache.contains_key(&key_b));
    assert!(!state.dir_candidate_cache.contains_key(&key_a_reloaded));
}
