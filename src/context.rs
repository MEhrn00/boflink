use std::{
    borrow::Cow,
    collections::HashSet,
    path::{Path, PathBuf},
};

use bumpalo::Bump;
use indexmap::{IndexMap, IndexSet};
use object::{coff::CoffFile, pe};
use typed_arena::Arena;

use crate::{
    archive::LinkArchive,
    bofapi::ApiSymbols,
    cli::CliOptions,
    file_path::FilePath,
    graph::{
        edge::{AssociativeEdge, DefinitionEdge, ImportEdge, RelocationEdge, WeakDefaultEdge},
        node::{CoffNode, LibraryNode, SectionNode, SymbolNode},
    },
};

/// Main linker state
pub struct LinkContext<'a> {
    /// Arenas for holding string data
    pub arena: &'a LinkerArena<'a>,

    /// Command line options
    pub options: CliOptions,

    /// The names of opened link libraries
    pub opened_library_names: HashSet<String>,

    /// Parsed COFF inputs
    pub input_coffs: IndexMap<FilePath<'a>, CoffFile<'a>>,

    /// Parsed lazily loaded archives
    pub lazy_archives: IndexMap<&'a Path, LinkArchive<'a>>,

    /// Symbols for the BOF API
    pub api_symbols: ApiSymbols<'a>,

    /// Symbols that were left unresolved
    pub unresolved_symbols: IndexSet<&'a str>,
}

impl<'a> LinkContext<'a> {
    pub fn new(arena: &'a LinkerArena<'a>, options: CliOptions) -> Self {
        Self {
            arena,
            options,
            opened_library_names: HashSet::new(),
            input_coffs: IndexMap::new(),
            lazy_archives: IndexMap::new(),
            api_symbols: ApiSymbols::default(),
            unresolved_symbols: IndexSet::new(),
        }
    }
}

#[derive(Default)]
pub struct LinkerArena<'a> {
    /// Bump allocator for holding dropless data
    pub bump: Bump,

    /// Arena containing opened files from disk
    pub files: Arena<FileBuffer>,

    /// Arena for section nodes
    pub sections: Arena<SectionNode<'a, 'a>>,

    /// Arena for COFF nodes
    pub coffs: Arena<CoffNode<'a>>,

    /// Arena for library nodes
    pub libraries: Arena<LibraryNode<'a, 'a>>,

    /// Arena for symbol nodes
    pub symbols: Arena<SymbolNode<'a, 'a>>,

    /// Arena for relocation edges
    pub relocs: Arena<RelocationEdge<'a, 'a>>,

    /// Arena for definition edges
    pub definitions: Arena<DefinitionEdge<'a, 'a>>,

    /// Arena for associative edges
    pub assocs: Arena<AssociativeEdge<'a, 'a>>,

    /// Arena for weak default edges
    pub weaks: Arena<WeakDefaultEdge<'a, 'a>>,

    /// Arena for import edges
    pub imports: Arena<ImportEdge<'a, 'a>>,
}

pub struct FileBuffer {
    pub path: PathBuf,
    pub data: Vec<u8>,
}

pub fn display_machine(machine: u16) -> Cow<'static, str> {
    match machine {
        pe::IMAGE_FILE_MACHINE_AMD64 => "IMAGE_FILE_MACHINE_UNKNOWN".into(),
        pe::IMAGE_FILE_MACHINE_I386 => "IMAGE_FILE_MACHINE_I386".into(),
        pe::IMAGE_FILE_MACHINE_ARM => "IMAGE_FILE_MACHINE_ARM".into(),
        pe::IMAGE_FILE_MACHINE_ARM64 => "IMAGE_FILE_MACHINE_ARM64".into(),
        pe::IMAGE_FILE_MACHINE_ARM64EC => "IMAGE_FILE_MACHINE_ARM64EC".into(),
        pe::IMAGE_FILE_MACHINE_ARM64X => "IMAGE_FILE_MACHINE_ARM64X".into(),
        pe::IMAGE_FILE_MACHINE_ARMNT => "IMAGE_FILE_MACHINE_ARMNT".into(),
        pe::IMAGE_FILE_MACHINE_THUMB => "IMAGE_FILE_MACHINE_THUMB".into(),
        pe::IMAGE_FILE_MACHINE_RISCV64 => "IMAGE_FILE_MACHINE_RISCV64".into(),
        pe::IMAGE_FILE_MACHINE_RISCV32 => "IMAGE_FILE_MACHINE_RISCV32".into(),
        pe::IMAGE_FILE_MACHINE_UNKNOWN => "IMAGE_FILE_MACHINE_UNKNOWN".into(),
        o => Cow::Owned(format!("{o:#x}")),
    }
}
