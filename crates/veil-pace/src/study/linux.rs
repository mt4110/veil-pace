use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rustix::fs::{self, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

use crate::guard::{InstallV1, parse_install_v1};
use crate::storage::{MAX_VERIFY_TOTAL_BYTES, StorageError};
use pace_core::schema::MAX_TOML_BYTES;

const LOCAL: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);
const CHILD: ResolveFlags = ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS);
const PATH_FLAGS: OFlags = OFlags::PATH.union(OFlags::CLOEXEC);
const DIR_FLAGS: OFlags = PATH_FLAGS.union(OFlags::DIRECTORY);
const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const MEMBERS: [&str; 6] = [
    "COMPLETE",
    "manifest.json",
    "truth.jsonl",
    "alerts.jsonl",
    "report.json",
    "report.md",
];

type Result<T> = std::result::Result<T, StorageError>;

fn os_error(errno: Errno, reason: &'static str, code: i32) -> StorageError {
    let code = if matches!(
        errno,
        Errno::IO | Errno::NOMEM | Errno::NFILE | Errno::MFILE | Errno::STALE
    ) {
        5
    } else {
        code
    };
    StorageError::new(reason, code)
}

fn metadata(file: &File) -> Result<Metadata> {
    file.metadata()
        .map_err(|_| StorageError::new("study_stat_failed", 5))
}

fn same_inode(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn same_snapshot(a: &Metadata, b: &Metadata) -> bool {
    same_inode(a, b)
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
        && a.mode() == b.mode()
        && a.uid() == b.uid()
        && a.gid() == b.gid()
        && a.nlink() == b.nlink()
}

fn permissions(meta: &Metadata, owner: u32, exact: Option<u32>) -> bool {
    meta.uid() == owner
        && exact.map_or_else(
            || meta.mode() & 0o022 == 0,
            |mode| meta.mode() & 0o7777 == mode,
        )
}

fn child(
    parent: &File,
    name: &OsStr,
    flags: OFlags,
    resolve: ResolveFlags,
    code: i32,
) -> Result<File> {
    fs::openat2(parent, name, flags, Mode::empty(), resolve)
        .map(File::from)
        .map_err(|e| os_error(e, "study_path_invalid", code))
}

fn absolute(path: &Path) -> Result<()> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.first() != Some(&b'/')
        || bytes[1..]
            .split(|b| *b == b'/')
            .any(|part| part.is_empty() || part == b"." || part == b".." || part.contains(&0))
    {
        return Err(StorageError::new("study_deployment_path_invalid", 3));
    }
    Ok(())
}

fn check_admin_dir(dir: &File) -> Result<()> {
    if !permissions(&metadata(dir)?, 0, None) {
        return Err(StorageError::new("study_admin_directory_permissions", 3));
    }
    Ok(())
}

fn admin_dir(path: &Path) -> Result<File> {
    let mut dir = fs::open("/", DIR_FLAGS, Mode::empty())
        .map(File::from)
        .map_err(|e| os_error(e, "study_root_open_failed", 3))?;
    check_admin_dir(&dir)?;
    for part in path.components().skip(1) {
        dir = child(&dir, part.as_os_str(), DIR_FLAGS, CHILD, 3)?;
        check_admin_dir(&dir)?;
    }
    Ok(dir)
}

struct Pinned {
    fd: File,
    meta: Metadata,
    code: i32,
}

impl Pinned {
    fn open(parent: &File, name: &OsStr, owner: u32, mode: Option<u32>, code: i32) -> Result<Self> {
        let fd = child(parent, name, PATH_FLAGS, LOCAL, code)?;
        let meta = metadata(&fd)?;
        if !meta.is_file() || meta.nlink() != 1 || !permissions(&meta, owner, mode) {
            return Err(StorageError::new("study_file_attributes_invalid", code));
        }
        Ok(Self { fd, meta, code })
    }

    fn reader(&self, proc_fds: &File) -> Result<File> {
        let number = self.fd.as_raw_fd().to_string();
        // Only an internally constructed numeric procfs symlink may be followed here.
        let file = fs::openat(proc_fds, number.as_str(), READ_FLAGS, Mode::empty())
            .map(File::from)
            .map_err(|e| os_error(e, "study_pinned_open_failed", self.code))?;
        self.unchanged(&file)?;
        Ok(file)
    }

    fn bytes(&self, proc_fds: &File, limit: usize) -> Result<Vec<u8>> {
        let len = usize::try_from(self.meta.len())
            .ok()
            .filter(|&n| n <= limit)
            .ok_or_else(|| StorageError::new("study_input_too_large", self.code))?;
        let file = self.reader(proc_fds)?;
        let mut bytes = Vec::with_capacity(len);
        (&file)
            .take(len as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| StorageError::new("study_read_failed", 5))?;
        if bytes.len() != len {
            return Err(StorageError::new("study_read_length_changed", self.code));
        }
        self.unchanged(&file)?;
        Ok(bytes)
    }

    fn unchanged(&self, file: &File) -> Result<()> {
        if !same_snapshot(&self.meta, &metadata(file)?) {
            return Err(StorageError::new("study_file_changed", self.code));
        }
        Ok(())
    }

    fn recheck(&self, parent: &File, name: &OsStr) -> Result<()> {
        let now = child(parent, name, PATH_FLAGS, LOCAL, self.code)?;
        self.unchanged(&now)
    }
}

fn required_parts(path: &Path, code: i32) -> Result<(&Path, &OsStr)> {
    path.parent()
        .zip(path.file_name())
        .ok_or_else(|| StorageError::new("study_path_invalid", code))
}

fn ensure_no_partial(run: &File) -> Result<()> {
    for name in ["COMPLETE.pending", "partial.json"] {
        match fs::openat2(run, name, PATH_FLAGS, Mode::empty(), LOCAL) {
            Err(Errno::NOENT) => (),
            Ok(_) => return Err(StorageError::new("incomplete_artifacts_present", 6)),
            Err(e) => return Err(os_error(e, "study_marker_invalid", 6)),
        }
    }
    Ok(())
}

pub(super) struct Deployment {
    install: InstallV1,
    proc_fds: File,
}

impl Deployment {
    pub(super) fn load() -> Result<Self> {
        let proc_fds = fs::open("/proc/self/fd", DIR_FLAGS, Mode::empty())
            .map(File::from)
            .map_err(|e| os_error(e, "study_procfs_unavailable", 3))?;
        if fs::fstatfs(&proc_fds)
            .map_err(|e| os_error(e, "study_procfs_unavailable", 3))?
            .f_type
            != fs::PROC_SUPER_MAGIC
        {
            return Err(StorageError::new("study_procfs_unavailable", 3));
        }
        let running = fs::open("/proc/self/exe", PATH_FLAGS, Mode::empty())
            .map(File::from)
            .map_err(|e| os_error(e, "study_executable_unavailable", 3))?;
        let path = std::env::current_exe()
            .map_err(|_| StorageError::new("study_executable_unavailable", 3))?;
        absolute(&path)?;
        let (parent, name) = required_parts(&path, 3)?;
        let dir = admin_dir(parent)?;
        let binary = Pinned::open(&dir, name, 0, None, 3)?;
        if !same_inode(&metadata(&running)?, &binary.meta) {
            return Err(StorageError::new("study_executable_changed", 3));
        }

        let install_name = OsStr::new("install-v1.json");
        let config = Pinned::open(&dir, install_name, 0, None, 3)?;
        let install = parse_install_v1(&config.bytes(&proc_fds, 4096)?)
            .map_err(|e| StorageError::new(e.reason, 3))?;
        config.recheck(&dir, install_name)?;
        let mut executable = binary.reader(&proc_fds)?;
        let mut hash = Sha256::new();
        let mut size = 0;
        let mut buffer = [0; 8192];
        loop {
            let read = executable
                .read(&mut buffer)
                .map_err(|_| StorageError::new("study_executable_read_failed", 5))?;
            if read == 0 {
                break;
            }
            size += read as u64;
            if size > binary.meta.len() {
                return Err(StorageError::new("study_executable_changed", 3));
            }
            hash.update(&buffer[..read]);
        }
        let mut digest = String::with_capacity(64);
        use std::fmt::Write as _;
        for byte in hash.finalize() {
            let _ = write!(digest, "{byte:02x}");
        }
        if size != binary.meta.len() || digest != install.cli_sha256 {
            return Err(StorageError::new("cli_hash_mismatch", 3));
        }
        binary.recheck(&dir, name)?;

        use rustix::process::{getegid, geteuid, getgid, getgroups, getuid};
        if getuid().as_raw() != install.uid
            || geteuid().as_raw() != install.uid
            || getgid().as_raw() != install.gid
            || getegid().as_raw() != install.gid
            || getgroups()
                .map_err(|_| StorageError::new("study_groups_unavailable", 3))?
                .iter()
                .any(|gid| gid.as_raw() != install.gid)
        {
            return Err(StorageError::new("study_identity_mismatch", 3));
        }
        absolute(Path::new(&install.input_root))?;
        absolute(Path::new(&install.output_root))?;
        Ok(Self { install, proc_fds })
    }

    pub(super) fn case_bytes(&self, path: &Path) -> Result<Vec<u8>> {
        let mut dir = admin_dir(Path::new(&self.install.input_root))?;
        let (parent, name) = required_parts(path, 3)?;
        for part in parent.components() {
            dir = child(&dir, part.as_os_str(), DIR_FLAGS, LOCAL, 3)?;
            check_admin_dir(&dir)?;
        }
        let case = Pinned::open(&dir, name, 0, None, 3)?;
        let bytes = case.bytes(&self.proc_fds, MAX_TOML_BYTES)?;
        case.recheck(&dir, name)?;
        Ok(bytes)
    }

    pub(super) fn snapshot(&self, name: &str) -> Result<BTreeMap<String, Vec<u8>>> {
        let (parent, root_name) = required_parts(Path::new(&self.install.output_root), 3)?;
        let parent = admin_dir(parent)?;
        let root = child(&parent, root_name, DIR_FLAGS, CHILD, 3)?;
        let uid = self.install.uid;
        let root_meta = metadata(&root)?;
        if !permissions(&root_meta, uid, Some(0o700)) {
            return Err(StorageError::new("study_output_permissions", 3));
        }
        let run_name = OsStr::new(name);
        let run = child(&root, run_name, DIR_FLAGS, LOCAL, 6)?;
        let run_meta = metadata(&run)?;
        if !permissions(&run_meta, uid, Some(0o700)) {
            return Err(StorageError::new("study_run_permissions", 6));
        }
        ensure_no_partial(&run)?;

        let mut total = 0_u64;
        let mut pinned = Vec::with_capacity(MEMBERS.len());
        for member in MEMBERS {
            let file = Pinned::open(&run, OsStr::new(member), uid, Some(0o600), 6)?;
            total = total
                .checked_add(file.meta.len())
                .ok_or_else(|| StorageError::new("artifacts_exceed_8mib", 6))?;
            if total > MAX_VERIFY_TOTAL_BYTES as u64 {
                return Err(StorageError::new("artifacts_exceed_8mib", 6));
            }
            pinned.push((member, file));
        }
        let mut files = BTreeMap::new();
        for (member, file) in &pinned {
            files.insert(
                (*member).to_owned(),
                file.bytes(&self.proc_fds, MAX_VERIFY_TOTAL_BYTES)?,
            );
        }
        for (member, file) in &pinned {
            file.recheck(&run, OsStr::new(member))?;
        }
        ensure_no_partial(&run)?;
        let current = child(&root, run_name, DIR_FLAGS, LOCAL, 6)?;
        if !same_snapshot(&run_meta, &metadata(&current)?) {
            return Err(StorageError::new("study_run_changed", 6));
        }
        let current_root = metadata(&child(&parent, root_name, DIR_FLAGS, CHILD, 3)?)?;
        if !same_inode(&current_root, &root_meta) || !permissions(&current_root, uid, Some(0o700)) {
            return Err(StorageError::new("study_output_changed", 3));
        }
        Ok(files)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs as host;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn pinned_content_and_name_are_checked_independently()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let dir = File::open(temp.path())?;
        let proc_fds = File::open("/proc/self/fd")?;
        let uid = rustix::process::getuid().as_raw();
        let artifact = OsStr::new("evidence");
        let original = temp.path().join(artifact);
        host::write(&original, b"original")?;
        host::set_permissions(&original, host::Permissions::from_mode(0o600))?;
        let pinned = Pinned::open(&dir, artifact, uid, Some(0o600), 6)?;
        assert_eq!(pinned.bytes(&proc_fds, 8)?, b"original");
        // Mutation after the attributes are pinned fails before the body is read.
        host::write(&original, b"x")?;
        assert_eq!(
            pinned.bytes(&proc_fds, 8).err().map(|e| e.exit_code),
            Some(6)
        );

        let pinned = Pinned::open(&dir, artifact, uid, Some(0o600), 6)?;
        let snapshot = pinned.bytes(&proc_fds, 8)?;
        host::rename(&original, temp.path().join("previous"))?;
        host::write(&original, b"different")?;
        assert_eq!(
            pinned.recheck(&dir, artifact).err().map(|e| e.exit_code),
            Some(6)
        );
        assert_eq!(snapshot, b"x");
        Ok(())
    }

    #[test]
    fn pinned_fifo_is_rejected_without_opening_its_body()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let dir = File::open(temp.path())?;
        fs::mknodat(&dir, "fifo", fs::FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
        let invalid = Pinned::open(
            &dir,
            OsStr::new("fifo"),
            rustix::process::getuid().as_raw(),
            Some(0o600),
            6,
        );
        assert_eq!(
            invalid.err().map(|e| e.reason),
            Some("study_file_attributes_invalid")
        );
        Ok(())
    }
}
