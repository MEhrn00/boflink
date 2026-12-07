use std::{
    collections::HashSet,
    path::{Path, PathBuf},
};

use bumpalo::Bump;
use indexmap::{IndexMap, IndexSet};
use object::coff::CoffFile;
use typed_arena::Arena;

use crate::{
    archive::LinkArchive, bofapi::ApiSymbols, cli::CliOptions, graph::SpecLinkGraph,
    linker::CoffPath,
};

/// Main linker state
pub struct LinkContext<'a> {
    /// Arenas for holding string data
    pub arena: &'a LinkerArena,

    /// Command line options
    pub options: CliOptions,

    /// The names of opened link libraries
    pub opened_library_names: HashSet<String>,

    /// Parsed COFF inputs
    pub input_coffs: IndexMap<CoffPath<'a>, CoffFile<'a>>,

    /// Parsed lazily loaded archives
    pub lazy_archives: IndexMap<&'a Path, LinkArchive<'a>>,

    /// Spec graph
    pub spec_graph: SpecLinkGraph,

    /// Symbols for the BOF API
    pub api_symbols: ApiSymbols<'a>,

    /// Symbols that were left unresolved
    pub unresolved_symbols: IndexSet<&'a str>,
}

impl<'a> LinkContext<'a> {
    pub fn new(arena: &'a LinkerArena, options: CliOptions) -> Self {
        Self {
            arena,
            options,
            opened_library_names: HashSet::new(),
            input_coffs: IndexMap::new(),
            lazy_archives: IndexMap::new(),
            spec_graph: SpecLinkGraph::new(),
            api_symbols: ApiSymbols::default(),
            unresolved_symbols: IndexSet::new(),
        }
    }
}

#[derive(Default)]
pub struct LinkerArena {
    /// Bump allocator for holding dropless data
    pub bump: Bump,

    /// Arena containing opened files from disk
    pub files: Arena<FileBuffer>,
}

pub struct FileBuffer {
    pub path: PathBuf,
    pub data: Vec<u8>,
}
