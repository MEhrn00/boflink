use std::{borrow::Cow, ffi::OsStr, path::Path};

use boflink_stdext::path::PathExt;
use bstr::ByteSlice;

/// An input file path either read from disk or in an archive.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilePath<'a> {
    path: &'a Path,
    member: Option<&'a [u8]>,
}

impl<'a> FilePath<'a> {
    pub fn new<S>(path: &'a S) -> Self
    where
        S: AsRef<OsStr> + ?Sized,
    {
        Self {
            path: Path::new(path),
            member: Default::default(),
        }
    }

    pub const fn with_member(&self, name: &'a [u8]) -> FilePath<'a> {
        FilePath {
            path: self.path,
            member: Some(name),
        }
    }

    pub const fn path(&self) -> &'a Path {
        self.path
    }

    pub const fn member(&self) -> Option<&'a [u8]> {
        self.member
    }

    pub fn member_path(&self) -> Option<Cow<'a, Path>> {
        self.member.map(|member| member.to_path_lossy())
    }

    pub fn display(&self) -> FilePathDisplay<'a> {
        FilePathDisplay {
            path: self.path,
            member: self.member,
        }
    }

    pub fn disk_path(&self) -> Cow<'a, Path> {
        if let Some(member) = self.member {
            Cow::Owned(
                self.path
                    .join(member.to_path_lossy())
                    .normalize_lexically_cpp(),
            )
        } else {
            Cow::Borrowed(self.path)
        }
    }
}

/// Display implementation for a [`FilePath`]
#[derive(Debug)]
pub struct FilePathDisplay<'a> {
    path: &'a Path,
    member: Option<&'a [u8]>,
}

impl std::fmt::Display for FilePathDisplay<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(member) = self.member {
            write!(
                f,
                "{}({})",
                self.path.display(),
                member.to_path_lossy().display()
            )
        } else {
            std::fmt::Display::fmt(&self.path.display(), f)
        }
    }
}

impl<'a> FilePathDisplay<'a> {
    pub fn file_names(&self) -> FileNamesDisplay<'_, 'a> {
        FileNamesDisplay(self)
    }
}

/// Displays a [`FilePath`] but only the file name components.
#[derive(Debug)]
pub struct FileNamesDisplay<'b, 'a>(&'b FilePathDisplay<'a>);

impl std::fmt::Display for FileNamesDisplay<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(member) = self.0.member {
            let member_path = member.to_path_lossy();
            write!(
                f,
                "{}({})",
                self.0.path.file_name().unwrap().display(),
                member_path.file_name().unwrap().display(),
            )
        } else {
            write!(f, "{}", self.0.path.file_name().unwrap().display())
        }
    }
}
