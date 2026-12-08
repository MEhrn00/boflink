use crate::file_path::FilePath;

/// A COFF node.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct CoffNode<'data> {
    /// The file this COFF was read from.
    path: FilePath<'data>,
}

impl<'data> CoffNode<'data> {
    pub const fn new(path: FilePath<'data>) -> CoffNode<'data> {
        Self { path }
    }

    /// Returns the COFF path.
    pub fn path(&self) -> &FilePath<'data> {
        &self.path
    }
}

impl std::fmt::Display for CoffNode<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.path.display(), f)
    }
}
