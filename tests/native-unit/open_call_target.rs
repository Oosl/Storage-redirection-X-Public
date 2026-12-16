use super::{AT_FDCWD, OpenCallTarget};
use std::ffi::{CStr, CString};

fn make_c_string(path: &str) -> CString {
    match CString::new(path) {
        Ok(value) => value,
        Err(error) => panic!("构造 CString 失败: {error:?}"),
    }
}

fn target_path_str(target: &OpenCallTarget) -> &str {
    // SAFETY: target.path 来自本测试持有的 CString 或 target 内部的 _path_owner，且以 NUL 结尾。
    let c_str = unsafe { CStr::from_ptr(target.path) };
    match c_str.to_str() {
        Ok(value) => value,
        Err(error) => panic!("读取目标路径 UTF-8 失败: {error:?}"),
    }
}

#[test]
fn openat_redirected_absolute_path_opens_final_path() {
    let orig = make_c_string("/storage/emulated/0/Download/a.bin");
    let final_path = "/storage/emulated/0/Android/data/com.example/sdcard/Download/a.bin";
    let target = OpenCallTarget::for_openat(42, orig.as_ptr(), final_path, false, true);
    assert_eq!(target.dirfd, AT_FDCWD);
    assert_eq!(target_path_str(&target), final_path);
}

#[test]
fn openat_redirected_relative_path_opens_final_path_with_at_fdcwd() {
    let orig = make_c_string("Download/a.bin");
    let final_path = "/storage/emulated/0/Android/data/com.example/sdcard/Download/a.bin";
    let target = OpenCallTarget::for_openat(42, orig.as_ptr(), final_path, true, true);
    assert_eq!(target.dirfd, AT_FDCWD);
    assert_eq!(target_path_str(&target), final_path);
}

#[test]
fn openat_unredirected_relative_path_keeps_original_dirfd_and_path() {
    let orig = make_c_string("Download/a.bin");
    let target = OpenCallTarget::for_openat(
        42,
        orig.as_ptr(),
        "/storage/emulated/0/Download/a.bin",
        true,
        false,
    );
    assert_eq!(target.dirfd, 42);
    assert_eq!(target.path, orig.as_ptr());
    assert_eq!(target_path_str(&target), "Download/a.bin");
}

#[test]
fn openat_unredirected_absolute_path_keeps_original_dirfd_and_path() {
    let orig = make_c_string("/storage/emulated/0/Download/../Download/a.bin");
    let target = OpenCallTarget::for_openat(
        42,
        orig.as_ptr(),
        "/storage/emulated/0/Download/a.bin",
        false,
        false,
    );
    assert_eq!(target.dirfd, 42);
    assert_eq!(target.path, orig.as_ptr());
    assert_eq!(
        target_path_str(&target),
        "/storage/emulated/0/Download/../Download/a.bin"
    );
}
