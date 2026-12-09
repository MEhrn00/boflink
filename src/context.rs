use std::{
    borrow::Cow,
    collections::HashSet,
    ffi::{OsStr, OsString},
    path::Path,
};

use bumpalo::Bump;
use indexmap::{IndexMap, IndexSet};
use object::pe;
use typed_arena::Arena;

use crate::{
    archive::LinkArchive,
    bofapi::ApiSymbols,
    cli::{CliOptions, InputArgContext},
    coff::InputCoffFile,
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

    /// Unique inputs
    pub unique: UniqueInputSet<'a>,

    /// Parsed COFF inputs
    pub input_coffs: Vec<InputCoffFile<'a>>,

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
            unique: UniqueInputSet::new(),
            input_coffs: Vec::new(),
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

    /// Arena for already allocated data buffers
    pub buffers: Arena<Vec<u8>>,

    /// Arena containing save OsStrings
    pub os_strings: Arena<OsString>,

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

/// Unique inputs handled during parsing.
#[derive(Default)]
pub struct UniqueInputSet<'a>(HashSet<UniqueInput<'a>>);

impl<'a> UniqueInputSet<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_path(&mut self, path: &'a Path, arg: InputArgContext) -> bool {
        self.insert(path.as_os_str(), arg, false)
    }

    pub fn insert_library(&mut self, name: &'a OsStr, arg: InputArgContext) -> bool {
        self.insert(name, arg, true)
    }

    fn insert(&mut self, name: &'a OsStr, arg: InputArgContext, library: bool) -> bool {
        let flags = UniqueInputFlags::builder()
            .static_(arg.in_static)
            .whole_archive(arg.in_whole_archive)
            .obj_lib(arg.in_lib)
            .library(library)
            .finish();
        self.0.insert(UniqueInput { name, flags })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct UniqueInput<'a> {
    name: &'a OsStr,
    flags: UniqueInputFlags,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UniqueInputFlags(u8);

impl UniqueInputFlags {
    fn builder() -> UniqueInputFlagsBuilder {
        UniqueInputFlagsBuilder(Self::empty())
    }
}

bitflags::bitflags! {
    impl UniqueInputFlags: u8 {
        const OBJ_LIB = 1;
        const WHOLE_ARCHIVE = 1 << 1;
        const FIND_STATIC = 1 << 2;
        const LIBRARY = 1 << 3;
    }
}

struct UniqueInputFlagsBuilder(UniqueInputFlags);

impl UniqueInputFlagsBuilder {
    fn static_(self, in_static: bool) -> Self {
        self.set_field(UniqueInputFlags::FIND_STATIC, in_static)
    }

    fn whole_archive(self, in_whole_archive: bool) -> Self {
        self.set_field(UniqueInputFlags::WHOLE_ARCHIVE, in_whole_archive)
    }

    fn obj_lib(self, in_lib: bool) -> Self {
        self.set_field(UniqueInputFlags::OBJ_LIB, in_lib)
    }

    fn library(self, value: bool) -> Self {
        self.set_field(UniqueInputFlags::LIBRARY, value)
    }

    fn set_field(mut self, field: UniqueInputFlags, value: bool) -> Self {
        self.0.set(field, value);
        self
    }

    fn finish(self) -> UniqueInputFlags {
        self.0
    }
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
