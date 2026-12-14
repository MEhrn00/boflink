use std::{
    collections::HashSet,
    ffi::OsStr,
    path::{Path, PathBuf},
};

use object::pe;
use os_str_bytes::OsStrBytesExt;
use typed_arena::Arena;

pub struct FoundFile {
    pub path: PathBuf,
    pub buffer: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct FileSearcher {
    sysroot: PathBuf,
    paths: Vec<PathBuf>,
}

impl FileSearcher {
    pub fn new<I, P>(sysroot: PathBuf, paths: I) -> Self
    where
        P: Into<PathBuf>,
        I: IntoIterator<Item = P>,
    {
        Self {
            sysroot,
            paths: paths.into_iter().map(Into::into).collect(),
        }
    }

    pub fn find_library(
        &self,
        name: &OsStr,
        find_static: bool,
        machine: pe::Machine,
    ) -> Option<FoundFile> {
        if find_static {
            self.find_static_library(name, machine)
        } else {
            self.find_dynamic_library(name, machine)
        }
    }

    pub fn find_dynamic_library(&self, name: &OsStr, machine: pe::Machine) -> Option<FoundFile> {
        if let Some(name) = name.strip_prefix(":") {
            return self.find_file(name, machine);
        }

        self.search_for(
            machine,
            [
                ("lib", "dll.a"),
                ("", "dll.a"),
                ("lib", "a"),
                ("", "lib"),
                ("lib", "lib"),
            ]
            .into_iter()
            .map(|(prefix, ext)| {
                let mut filename = PathBuf::new();
                filename.as_mut_os_string().push(prefix);
                filename.as_mut_os_string().push(name);
                filename.add_extension(ext);
                filename.into_os_string()
            }),
        )
    }

    pub fn find_static_library(&self, name: &OsStr, machine: pe::Machine) -> Option<FoundFile> {
        if let Some(name) = name.strip_prefix(":") {
            return self.find_file(name, machine);
        }
        let mut filename = PathBuf::from("lib");
        filename.as_mut_os_string().push(name);
        filename.add_extension("a");
        self.search_for(machine, [filename].iter()).or_else(|| {
            let mut filename = PathBuf::from(name);
            filename.add_extension("lib");
            self.search_for(machine, [filename].iter())
        })
    }

    pub fn find_file(&self, name: &OsStr, machine: pe::Machine) -> Option<FoundFile> {
        self.search_for(machine, [name].iter())
    }

    fn search_for<I, N>(&self, machine: pe::Machine, names: I) -> Option<FoundFile>
    where
        I: Iterator<Item = N> + Clone,
        N: AsRef<OsStr>,
    {
        let (lower, upper) = self.paths.iter().size_hint();
        let mut visited = HashSet::with_capacity(upper.unwrap_or(lower));
        let bump = Arena::with_capacity(visited.capacity());
        let save = |path: PathBuf| bump.alloc(path).as_path();

        let search_in = |dir: &Path| -> Option<FoundFile> {
            let mut path = dir.join("base");
            for name in names.clone() {
                path.set_file_name(name.as_ref());
                if let Some(buffer) = try_open_path(&path) {
                    return Some(FoundFile { path, buffer });
                }
            }
            None
        };

        for search_path in self.paths.iter() {
            let search_path = search_path.as_ref();
            if visited.insert(search_path)
                && let Some(found) = search_in(search_path)
            {
                return Some(found);
            }
        }

        if !self.sysroot.as_os_str().is_empty() {
            let subdirs = ["usr/local", "", "usr"];
            if let Some(libdir) = machine_to_libdir(machine) {
                for subdir in subdirs {
                    let dir = save(self.sysroot.join(subdir).join(libdir));
                    if visited.insert(dir)
                        && let Some(found) = search_in(dir)
                    {
                        return Some(found);
                    }
                }
            }

            for subdir in subdirs {
                let dir = save(self.sysroot.join(subdir).join("lib"));
                if visited.insert(dir)
                    && let Some(found) = search_in(dir)
                {
                    return Some(found);
                }
            }
        }

        None
    }
}

fn machine_to_libdir(machine: pe::Machine) -> Option<&'static Path> {
    Some(Path::new(match machine {
        pe::IMAGE_FILE_MACHINE_I386 => "lib32",
        pe::IMAGE_FILE_MACHINE_AMD64 => "lib64",
        _ => return None,
    }))
}

fn try_open_path(path: &Path) -> Option<Vec<u8>> {
    std::fs::read(path)
        .inspect_err(|e| log::debug!("attempt to open {} failed: {e}", path.display()))
        .ok()
}
