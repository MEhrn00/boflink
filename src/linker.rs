use std::path::Path;

use crate::logging;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct CoffPath<'a> {
    pub file_path: &'a Path,
    pub member_path: Option<&'a Path>,
}

impl std::fmt::Display for CoffPath<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(member) = self.member_path {
            write!(f, "{}({})", self.file_path.display(), member.display())
        } else {
            write!(f, "{}", self.file_path.display())
        }
    }
}

pub fn check_errored() {
    if logging::logger().has_error() {
        std::process::exit(1)
    }
}
