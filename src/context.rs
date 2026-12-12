use std::{
    borrow::Cow,
    collections::HashSet,
    env,
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

use boflink_stdext::path::PathExt;
use bumpalo::Bump;
use indexmap::IndexSet;
use object::pe;
use typed_arena::Arena;

use crate::{
    archive::LinkArchive,
    bofapi::ApiSymbols,
    cli::{CliOptions, Emulation},
    coff::InputCoffFile,
    file_search::FileSearcher,
    graph::{
        edge::{AssociativeEdge, DefinitionEdge, ImportEdge, RelocationEdge, WeakDefaultEdge},
        node::{CoffNode, LibraryNode, SectionNode, SymbolNode},
    },
};

/// Main linker state
pub struct LinkContext<'a> {
    /// Arenas for holding string data
    pub arena: &'a LinkerArena<'a>,

    /// Link options
    pub options: LinkOptions,

    /// Unique inputs
    pub unique: UniqueInputSet<'a>,

    /// File searcher
    pub searcher: FileSearcher,

    /// Parsed COFF inputs
    pub input_coffs: Vec<InputCoffFile<'a>>,

    /// Parsed lazily loaded archives
    pub lazy_archives: Vec<LinkArchive<'a>>,

    /// Symbols for the BOF API
    pub api_symbols: ApiSymbols<'a>,

    /// Symbols that were left unresolved
    pub unresolved_symbols: IndexSet<&'a str>,
}

impl<'a> LinkContext<'a> {
    pub fn new(arena: &'a LinkerArena<'a>, options: &mut CliOptions) -> Self {
        let searcher = make_searcher(options);
        Self {
            arena,
            options: LinkOptions::new(options),
            searcher,
            unique: UniqueInputSet::new(),
            input_coffs: Vec::new(),
            lazy_archives: Vec::new(),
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

/// Link-specific options from the command line
pub struct LinkOptions {
    pub custom_api: Option<OsString>,
    pub dump_link_graph: Option<PathBuf>,
    pub entry: String,
    pub merge_groups: bool,
    pub gc_sections: bool,
    pub ignore_unresolved_symbol: Vec<String>,
    pub machine: Option<Emulation>,
    pub merge_bss: bool,
    pub print_gc_sections: bool,
    pub require_defined: Vec<String>,
    pub trace: bool,
    pub warn_unresolved_symbols: bool,
}

impl LinkOptions {
    pub fn new(options: &mut CliOptions) -> Self {
        Self {
            custom_api: options.custom_api.take(),
            dump_link_graph: options.dump_link_graph.take(),
            entry: std::mem::take(&mut options.entry),
            merge_groups: options.merge_groups,
            gc_sections: options.gc_sections,
            ignore_unresolved_symbol: std::mem::take(&mut options.ignore_unresolved_symbol)
                .into_iter()
                .collect::<IndexSet<_>>()
                .into_iter()
                .collect::<_>(),
            machine: options.machine,
            merge_bss: options.merge_bss,
            print_gc_sections: options.print_gc_sections,
            require_defined: std::mem::take(&mut options.require_defined)
                .into_iter()
                .collect::<IndexSet<_>>()
                .into_iter()
                .collect::<_>(),
            trace: options.trace,
            warn_unresolved_symbols: options.warn_unresolved_symbols,
        }
    }
}

bitflags::bitflags! {
    /// Flags applied to linker inputs affecting how they are read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct InputFlags: u8 {
        /// If the input was wrapped inside of a `--start-lib ... --end-lib` pair.
        ///
        /// This causes object files to start in a lazy state
        const OBJ_LIB = 1;

        /// If the input was wrapped inside of a `--whole-archive ... --no-whole-archive` pair.
        ///
        /// This causes archive file inputs to include all members as live
        const WHOLE_ARCHIVE = 1 << 1;

        /// Whether to search for the static version of the specified library.
        ///
        /// Only affects library names and not paths
        const FIND_STATIC = 1 << 2;
    }
}

/// Unique inputs handled during parsing.
#[derive(Default)]
pub struct UniqueInputSet<'a>(HashSet<UniqueInput<'a>>);

impl<'a> UniqueInputSet<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_path(&mut self, path: &'a Path, flags: InputFlags) -> bool {
        self.insert(path.as_os_str(), flags, false)
    }

    pub fn insert_library(&mut self, name: &'a OsStr, flags: InputFlags) -> bool {
        self.insert(name, flags, true)
    }

    fn insert(&mut self, name: &'a OsStr, flags: InputFlags, library: bool) -> bool {
        self.0.insert(UniqueInput {
            name,
            flags: UniqueInputFlags::from(flags)
                | if library {
                    UniqueInputFlags::LIBRARY
                } else {
                    UniqueInputFlags::empty()
                },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct UniqueInput<'a> {
    name: &'a OsStr,
    flags: UniqueInputFlags,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UniqueInputFlags(u8);

bitflags::bitflags! {
    impl UniqueInputFlags: u8 {
        const OBJ_LIB = 1;
        const WHOLE_ARCHIVE = 1 << 1;
        const FIND_STATIC = 1 << 2;
        const LIBRARY = 1 << 3;
    }
}

impl From<InputFlags> for UniqueInputFlags {
    fn from(value: InputFlags) -> Self {
        Self(value.bits())
    }
}

fn make_searcher(options: &mut CliOptions) -> FileSearcher {
    let sysroot = options.sysroot.take().unwrap_or_default();
    let cli_paths = std::mem::take(&mut options.library_path)
        .into_iter()
        .map(|path| path.normalize_lexically_cpp());

    let lib_env = cfg!(windows).then_some(env::var_os("LIB")).flatten();
    let env_paths = lib_env
        .iter()
        .flat_map(|path| env::split_paths(path).map(|path| path.normalize_lexically_cpp()));

    FileSearcher::new(sysroot, cli_paths.chain(env_paths).collect::<IndexSet<_>>())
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
