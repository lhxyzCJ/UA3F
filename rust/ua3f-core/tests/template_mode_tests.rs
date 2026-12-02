//! Template-config file metadata (Go writes `config.yaml` with mode 0644).

use ua3f_core::config::generate_template_config_to;

// Kept in its own test binary: the umask is process-global and this test
// deliberately clears it to observe the creation mode.
#[test]
fn generated_template_is_written_with_mode_0644() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config.yaml");

    // SAFETY: `umask` only changes process state; the previous value is
    // restored immediately after the file is created.
    let previous = unsafe { libc::umask(0) };
    let result = generate_template_config_to(true, &path);
    unsafe { libc::umask(previous) };
    result.expect("template config should be written");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = std::fs::metadata(&path)
            .expect("template metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644);
    }
}
