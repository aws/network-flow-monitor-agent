// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Maps cgroup v2 ids to cgroup paths and Kubernetes pod UIDs.
//! A cgroup id is the inode number of its directory in the cgroup2 filesystem.

use hashbrown::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long to wait before rescanning for a cgroup id that a scan could not find.
const NEGATIVE_RETRY: Duration = Duration::from_secs(1);
const MAX_SCAN_DEPTH: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupInfo {
    /// Path relative to the cgroup root, e.g. `system.slice/kubelet.service`.
    pub path: String,
    pub pod_uid: Option<String>,
}

#[derive(Debug)]
struct Entry {
    info: CgroupInfo,
    gone_since: Option<Instant>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResolverCounters {
    pub scans: u64,
    pub scan_dirs: u64,
    pub cached: u64,
}

pub struct CgroupResolver {
    root: PathBuf,
    entries: HashMap<u64, Entry>,
    misses: HashMap<u64, Instant>,
    retention: Duration,
    counters: ResolverCounters,
}

impl CgroupResolver {
    pub fn new(root: impl Into<PathBuf>, retention: Duration) -> Self {
        Self {
            root: root.into(),
            entries: HashMap::new(),
            misses: HashMap::new(),
            retention,
            counters: ResolverCounters::default(),
        }
    }

    /// Returns the cgroup for `id`, scanning the hierarchy once on a cache miss.
    pub fn resolve(&mut self, id: u64, now: Instant) -> Option<CgroupInfo> {
        if let Some(entry) = self.entries.get(&id) {
            return Some(entry.info.clone());
        }
        if let Some(last) = self.misses.get(&id) {
            if now.duration_since(*last) < NEGATIVE_RETRY {
                return None;
            }
        }
        self.scan(now);
        match self.entries.get(&id) {
            Some(entry) => {
                self.misses.remove(&id);
                Some(entry.info.clone())
            }
            None => {
                self.misses.insert(id, now);
                None
            }
        }
    }

    /// Returns a cached mapping without scanning.
    pub fn cached(&self, id: u64) -> Option<CgroupInfo> {
        self.entries.get(&id).map(|e| e.info.clone())
    }

    /// Walks the cgroup hierarchy. Cgroups that disappeared are kept for the retention period so
    /// that events from short-lived pods can still be attributed at publish time.
    pub fn scan(&mut self, now: Instant) {
        self.counters.scans += 1;
        let mut found: HashMap<u64, String> = HashMap::new();
        let mut stack: Vec<(PathBuf, usize)> = vec![(self.root.clone(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            let Ok(meta) = fs::symlink_metadata(&dir) else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
            self.counters.scan_dirs += 1;
            let rel = dir
                .strip_prefix(&self.root)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            found.insert(meta.ino(), rel);
            if depth >= MAX_SCAN_DEPTH {
                continue;
            }
            if let Ok(children) = fs::read_dir(&dir) {
                for child in children.flatten() {
                    if child.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                        stack.push((child.path(), depth + 1));
                    }
                }
            }
        }

        for (id, entry) in self.entries.iter_mut() {
            if !found.contains_key(id) && entry.gone_since.is_none() {
                entry.gone_since = Some(now);
            }
        }
        for (id, path) in found {
            let pod_uid = pod_uid_from_path(Path::new(&path));
            self.entries.insert(
                id,
                Entry {
                    info: CgroupInfo { path, pod_uid },
                    gone_since: None,
                },
            );
        }
        self.prune(now);
    }

    pub fn prune(&mut self, now: Instant) {
        let retention = self.retention;
        self.entries.retain(|_, e| match e.gone_since {
            Some(t) => now.duration_since(t) < retention,
            None => true,
        });
        self.misses
            .retain(|_, t| now.duration_since(*t) < retention.max(NEGATIVE_RETRY));
        self.counters.cached = self.entries.len() as u64;
    }

    pub fn counters(&self) -> ResolverCounters {
        ResolverCounters {
            cached: self.entries.len() as u64,
            ..self.counters
        }
    }
}

/// Extracts the pod UID from a kubelet cgroup path. Handles both cgroup drivers:
/// - systemd: `kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod<uid_with_underscores>.slice/...`
/// - cgroupfs: `kubepods/burstable/pod<uid>/<container>`
pub fn pod_uid_from_path(path: &Path) -> Option<String> {
    let mut in_kubepods = false;
    for comp in path.components() {
        let comp = comp.as_os_str().to_string_lossy();
        if comp.starts_with("kubepods") && !in_kubepods {
            in_kubepods = true;
            if comp == "kubepods" || comp == "kubepods.slice" {
                continue;
            }
        }
        if !in_kubepods {
            continue;
        }
        let name = comp.strip_suffix(".slice").unwrap_or(&comp);
        let candidate = if let Some(rest) = name.strip_prefix("pod") {
            rest
        } else if let Some(idx) = name.rfind("-pod") {
            &name[idx + 4..]
        } else {
            continue;
        };
        let uid = candidate.replace('_', "-");
        if is_uuid(&uid) {
            return Some(uid);
        }
    }
    None
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.chars().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const UID: &str = "0f4d8b52-6e3a-4c1e-9b7a-1d2e3f4a5b6c";

    #[test]
    fn test_pod_uid_systemd_driver() {
        let p = format!(
            "kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{}.slice/cri-containerd-abc.scope",
            UID.replace('-', "_")
        );
        assert_eq!(pod_uid_from_path(Path::new(&p)), Some(UID.into()));

        let guaranteed = format!("kubepods.slice/kubepods-pod{}.slice", UID.replace('-', "_"));
        assert_eq!(pod_uid_from_path(Path::new(&guaranteed)), Some(UID.into()));
    }

    #[test]
    fn test_pod_uid_cgroupfs_driver() {
        let p = format!("kubepods/besteffort/pod{UID}/0123456789abcdef");
        assert_eq!(pod_uid_from_path(Path::new(&p)), Some(UID.into()));
        let guaranteed = format!("kubepods/pod{UID}");
        assert_eq!(pod_uid_from_path(Path::new(&guaranteed)), Some(UID.into()));
    }

    #[test]
    fn test_pod_uid_not_a_pod() {
        for p in [
            "system.slice/kubelet.service",
            "kubepods.slice/kubepods-burstable.slice",
            "kubepods/burstable",
            "user.slice/pod1234",
        ] {
            assert_eq!(pod_uid_from_path(Path::new(p)), None, "{p}");
        }
    }

    #[test]
    fn test_resolver_keeps_deleted_cgroups_for_retention() {
        let root = tempfile::tempdir().unwrap();
        let pod_dir = root.path().join(format!("kubepods/burstable/pod{UID}/ctr"));
        fs::create_dir_all(&pod_dir).unwrap();
        let id = fs::metadata(&pod_dir).unwrap().ino();

        let retention = Duration::from_secs(30);
        let mut resolver = CgroupResolver::new(root.path(), retention);
        let t0 = Instant::now();
        let info = resolver.resolve(id, t0).unwrap();
        assert_eq!(info.pod_uid.as_deref(), Some(UID));
        assert_eq!(info.path, format!("kubepods/burstable/pod{UID}/ctr"));

        // The pod goes away; the mapping must survive until the retention elapses.
        fs::remove_dir_all(root.path().join("kubepods")).unwrap();
        resolver.scan(t0 + Duration::from_secs(1));
        assert!(resolver.cached(id).is_some());
        resolver.prune(t0 + Duration::from_secs(1) + retention);
        assert!(resolver.cached(id).is_none());
    }

    #[test]
    fn test_resolver_negative_cache_limits_rescans() {
        let root = tempfile::tempdir().unwrap();
        let mut resolver = CgroupResolver::new(root.path(), Duration::from_secs(30));
        let t0 = Instant::now();
        assert!(resolver.resolve(u64::MAX, t0).is_none());
        assert!(resolver
            .resolve(u64::MAX, t0 + Duration::from_millis(10))
            .is_none());
        assert_eq!(resolver.counters().scans, 1);
        assert!(resolver.resolve(u64::MAX, t0 + NEGATIVE_RETRY).is_none());
        assert_eq!(resolver.counters().scans, 2);
    }
}
