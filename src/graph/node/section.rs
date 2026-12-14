use std::{
    cell::{Cell, OnceCell},
    collections::{HashSet, VecDeque},
    hash::{DefaultHasher, Hasher},
};

use object::pe;

use crate::graph::edge::{
    AssociativeEdge, DefinitionEdge, EdgeList, IncomingEdges, OutgoingEdges, RelocationEdge,
};

use super::CoffNode;

/// Shift value for extracting the alignment value from section characteristic
/// flags
const IMAGE_SCN_ALIGN_SHIFT: u32 = 20;

/// Mask value for extracting `IMAGE_SCN_CNT_*` flags.
const IMAGE_SCN_CNT_MASK: pe::SectionFlags = pe::SectionFlags(0xe0);

/// Mask value for extracting the upper `IMAGE_SCN_MEM_*` flags. This excludes
/// the lower reserved ones.
const IMAGE_SCN_MEM_MASK: pe::SectionFlags = pe::SectionFlags(0xfe000000);

/// A section node in the graph.
pub struct SectionNode<'arena, 'data> {
    /// The list of outgoing relocation edges for this section.
    relocation_edges: EdgeList<'arena, RelocationEdge<'arena, 'data>, OutgoingEdges>,

    /// The list of incoming definition edges for this section.
    definition_edges: EdgeList<'arena, DefinitionEdge<'arena, 'data>, IncomingEdges>,

    /// The list of outgoing COMDAT associative edges for this section.
    associative_edges: EdgeList<'arena, AssociativeEdge<'arena, 'data>, OutgoingEdges>,

    /// The COFF this section is from.
    coff: &'arena CoffNode<'data>,

    /// The rebased virtual address of the section.
    virtual_address: Cell<u32>,

    /// If this section is to be discarded.
    discarded: Cell<bool>,

    /// The name of the section.
    name: SectionName<'arena>,

    /// The section characteristic flags.
    flags: pe::SectionFlags,

    /// The section data.
    data: Cell<SectionNodeData<'arena>>,

    /// The data checksum
    checksum: Cell<u32>,

    /// The cached section type.
    ///
    /// This can be kept as a `OnceCell` unless the section name or section
    /// characteristics get wrapped in a Cell.
    kind: OnceCell<SectionCategory>,
}

impl<'arena, 'data> SectionNode<'arena, 'data> {
    pub fn new(
        name: impl Into<SectionName<'arena>>,
        flags: pe::SectionFlags,
        data: SectionNodeData<'arena>,
        checksum: u32,
        coff: &'arena CoffNode<'data>,
    ) -> SectionNode<'arena, 'data> {
        Self {
            relocation_edges: EdgeList::new(),
            definition_edges: EdgeList::new(),
            associative_edges: EdgeList::new(),
            virtual_address: Cell::new(0),
            discarded: Cell::new(false),
            coff,
            data: Cell::new(data),
            flags,
            checksum: Cell::from(checksum),
            name: name.into(),
            kind: OnceCell::new(),
        }
    }

    /// Returns the list of outgoing relocation edges for this section.
    pub fn relocations(&self) -> &EdgeList<'arena, RelocationEdge<'arena, 'data>, OutgoingEdges> {
        &self.relocation_edges
    }

    /// Returns the list of incoming relocation edges for this section.
    pub fn definitions(&self) -> &EdgeList<'arena, DefinitionEdge<'arena, 'data>, IncomingEdges> {
        &self.definition_edges
    }

    /// If this is a code section, attempts to find the associated .pdata section
    /// with the exception information.
    pub fn find_associated_pdata_section(&self) -> Option<&'arena SectionNode<'arena, 'data>> {
        if !self.flags.contains(pe::IMAGE_SCN_CNT_CODE) {
            return None;
        }

        // Check to see if the associative edge was already added to this code
        // section
        if let Some(pdata_section) = self.associative_edges().iter().find_map(|edge| {
            let target_section = edge.target();
            (target_section.name().group_name() == ".pdata").then_some(target_section)
        }) {
            return Some(pdata_section);
        }

        // Traverse through incoming relocations to find the .pdata section
        // which references this code section.
        for possible_joined_symbol in self.definitions().iter().filter_map(|edge| {
            let defined_symbol = edge.source();
            (defined_symbol.storage_class() == pe::IMAGE_SYM_CLASS_LABEL
                || defined_symbol.is_section_symbol())
            .then_some(defined_symbol)
        }) {
            if let Some(pdata_section) =
                possible_joined_symbol.references().iter().find_map(|edge| {
                    let source_section = edge.source();
                    (source_section.name().group_name() == ".pdata").then_some(source_section)
                })
            {
                return Some(pdata_section);
            }
        }

        None
    }

    /// Returns the list of output associative section edges for this section.
    /// If this section is linked, the adjacent sections must also be linked.
    pub fn associative_edges(
        &self,
    ) -> &EdgeList<'arena, AssociativeEdge<'arena, 'data>, OutgoingEdges> {
        &self.associative_edges
    }

    /// Returns an iterator over all of the adjacent section nodes.
    ///
    /// This only returns outgoing adjacency and not incoming.
    ///
    ///
    /// Adjacent sections are all section nodes which have a direct outgoing
    /// connection
    /// - section node -> associative edge -> section node
    ///
    /// A "next-hop" connection through a symbol node
    /// - section node -> relocation edge -> symbol node -> definition edge -> section node.
    ///
    /// A "next-hop" connection through a symbol's weak default definition
    /// - "section node" -> relocation edge -> symbol node -> weak default edge
    ///   -> symbol node -> section node.
    pub fn adjacent_sections(&self) -> impl Iterator<Item = &'arena SectionNode<'arena, 'data>> {
        self.associative_edges()
            .iter()
            .map(|associative_edge| associative_edge.target())
            .chain(self.relocations().iter().flat_map(|relocation_edge| {
                let symbol = relocation_edge.target();

                symbol
                    .definitions()
                    .iter()
                    .chain(symbol.weak_default_definitions())
                    .take(1)
                    .map(|definition_edge| definition_edge.target())
            }))
    }

    /// Perform a BFS traversal over the associative section edges starting
    /// from this section.
    pub fn associative_bfs(&'arena self) -> AssociativeBfs<'arena, 'data> {
        let queue = VecDeque::from([self]);
        let mut h = DefaultHasher::new();
        std::ptr::hash(self, &mut h);
        let visited = HashSet::from([h.finish()]);
        AssociativeBfs { queue, visited }
    }

    /// Perform a DFS traversal over reachable sections.
    ///
    /// Reachable sections are sections which have some form of outgoing
    /// connection. This includes direct outgoing connections (i.e. associative
    /// section edge connections) and indirect, single-hop,
    /// relocation -> symbol -> definition -> section connections.
    pub fn reachable_dfs(&'arena self) -> ReachableDfs<'arena, 'data> {
        ReachableDfs {
            stack: VecDeque::from([self]),
            visited: HashSet::new(),
        }
    }

    /// Returns the COFF associated with this section.
    ///
    /// This is the COFF where the section node was sourced from.
    pub fn coff(&self) -> &'arena CoffNode<'data> {
        self.coff
    }

    /// Marks this section as being discarded.
    pub fn discard(&self) {
        self.discarded.set(true);
    }

    /// Sets the discarded value for the section.
    pub fn set_discarded(&self, val: bool) {
        self.discarded.set(val);
    }

    /// Keeps this section.
    pub fn keep(&self) {
        self.discarded.set(false);
    }

    /// Returns `true` if this section was discarded.
    pub fn is_discarded(&self) -> bool {
        self.discarded.get()
    }

    /// Returns `true` if this is a debug section.
    pub fn is_debug(&self) -> bool {
        self.name().group_name() == ".debug"
            && self
                .name()
                .group_ordering()
                .is_some_and(|val| val == "S" || val == "T" || val == "P" || val == "F")
    }

    /// Returns `true` if this is a COMDAT section.
    pub fn is_comdat(&self) -> bool {
        self.flags.contains(pe::IMAGE_SCN_LNK_COMDAT)
    }

    /// Returns the name of the section.
    pub fn name(&self) -> SectionName<'arena> {
        self.name
    }

    /// Returns the characteristic flags associated with this section.
    pub fn flags(&self) -> pe::SectionFlags {
        self.flags
    }

    /// Returns the data associated with this section.
    pub fn data(&self) -> SectionNodeData<'arena> {
        self.data.get()
    }

    /// Sets the size value if this section contains uninitialized data.
    pub fn set_uninitialized_size(&self, val: u32) {
        if matches!(self.data(), SectionNodeData::Uninitialized(_)) {
            self.data.set(SectionNodeData::Uninitialized(val));
        }
    }

    /// Returns the checksum value for the section data.
    pub fn checksum(&self) -> u32 {
        self.checksum.get()
    }

    /// Replaces the checksum value for the section data.
    pub fn replace_checksum(&self, val: u32) {
        self.checksum.set(val);
    }

    /// Returns the assigned virtual address of the section.
    pub fn virtual_address(&self) -> u32 {
        self.virtual_address.get()
    }

    /// Assigns a virtual address for the section.
    pub fn assign_virtual_address(&self, val: u32) {
        self.virtual_address.set(val);
    }

    /// Returns the type of section.
    pub fn typ(&self) -> SectionCategory {
        *self
            .kind
            .get_or_init(|| SectionCategory::from_name_and_flags(self.name(), self.flags()))
    }

    /// Returns `true` if this is a section with GCC metadata.
    pub fn is_gccmetadata(&self) -> bool {
        self.name().as_str() == ".rdata$zzz"
            && self.relocations().is_empty()
            && self.definitions().len() == 1
    }
}

impl std::fmt::Debug for SectionNode<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SectionNode")
            .field("name", &self.name)
            .field("characteristics", &self.flags)
            .field("virtual_address", &self.virtual_address)
            .field("discarded", &self.discarded)
            .field("checksum", &self.checksum)
            .field("data", &self.data)
            .finish_non_exhaustive()
    }
}

// TODO: Make this a wrapper around an unsized `[u8]`. Use `BStr` to handle
// display impl.
/// A section name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SectionName<'data>(&'data str);

impl<'data> SectionName<'data> {
    pub fn as_str(&self) -> &'data str {
        self.0
    }

    /// Returns the `group name` value (`<group name>$<group ordering>`) from
    /// the section name.
    pub fn group_name(&self) -> &'data str {
        self.0
            .split_once('$')
            .map(|(group_name, _)| group_name)
            .unwrap_or(self.0)
    }

    /// Returns the `group ordering` value (`<group name>$<group ordering>`)
    /// from the section name if this is a grouped section.
    pub fn group_ordering(&self) -> Option<&'data str> {
        self.0
            .split_once('$')
            .map(|(_, group_ordering)| group_ordering)
    }
}

impl<'data> From<&'data str> for SectionName<'data> {
    fn from(value: &'data str) -> Self {
        Self(value)
    }
}

impl std::fmt::Display for SectionName<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// The section data.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SectionNodeData<'arena> {
    Initialized(&'arena [u8]),
    Uninitialized(u32),
}

impl SectionNodeData<'_> {
    pub fn len(&self) -> usize {
        match self {
            Self::Initialized(data) => data.len(),
            Self::Uninitialized(size) => *size as usize,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Key for partitioning output sections.
///
/// # Note
/// This determines output section ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SectionKey<'a> {
    /// A standard section
    Standard(SectionCategory),

    /// Other type of section
    Other {
        name: SectionName<'a>,
        oflags: pe::SectionFlags,
    },
}

impl<'a> SectionKey<'a> {
    pub fn new(name: SectionName<'a>, flags: pe::SectionFlags) -> Self {
        match SectionCategory::from_name_and_flags(name, flags) {
            SectionCategory::Other => Self::Other {
                name,
                oflags: flags & (IMAGE_SCN_CNT_MASK | IMAGE_SCN_MEM_MASK),
            },
            o => Self::Standard(o),
        }
    }

    pub const fn code() -> Self {
        Self::Standard(SectionCategory::Code)
    }

    pub const fn data() -> Self {
        Self::Standard(SectionCategory::InitializedData)
    }

    pub const fn bss() -> Self {
        Self::Standard(SectionCategory::UninitializedData)
    }
}

// TODO: Merge this in with the [`SectionKey`] enum.
/// Categorized section types.
///
/// # Important
/// Output sections are ordered based on the ordering of this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SectionCategory {
    /// Executable code
    Code,

    /// Initialized data
    InitializedData,

    /// Uninitialized data
    UninitializedData,

    /// Exception unwind information
    ExceptionUnwind,

    /// Exception information
    Exception,

    /// Read-only initialized data
    ReadOnlyData,

    /// CLR metadata
    ClrMetadata,

    /// Section contains precompiled debug types
    PrecompiledDebugTypes,

    /// Section contains debug symbols
    DebugSymbols,

    /// Section contains debug types
    DebugTypes,

    /// Section contains linker options
    LinkerOptions,

    /// Section contains export tables
    ExportTables,

    /// Section contains import tables
    ImportTables,

    /// Resource directory
    ResourceDirectory,

    /// GP-relative uninitialized data
    GPRelUninitialized,

    /// GP-relative initialized data
    GPRelInitialized,

    /// GP-relative read-only data
    GPRelReadOnly,

    /// Registered exception handler data
    RegisteredExceptionHandler,

    /// Thread-local storage
    Tls,

    /// Other type of section
    Other,
}

impl SectionCategory {
    pub fn from_name_and_flags(name: SectionName<'_>, flags: pe::SectionFlags) -> SectionCategory {
        // All reserved section names start with a `.` so bail early if this is
        // a weird name
        if !name.as_str().starts_with('.') {
            return Self::Other;
        }

        let group_name = name.group_name();
        // Extracted flags that are only relevant for output sections.
        let oflags = flags & (IMAGE_SCN_MEM_MASK | IMAGE_SCN_CNT_MASK);

        let code = pe::IMAGE_SCN_CNT_CODE;
        let data = pe::IMAGE_SCN_CNT_INITIALIZED_DATA;
        let bss = pe::IMAGE_SCN_CNT_UNINITIALIZED_DATA;
        let r = pe::IMAGE_SCN_MEM_READ;
        let w = pe::IMAGE_SCN_MEM_WRITE;
        let x = pe::IMAGE_SCN_MEM_EXECUTE;
        let discard = pe::IMAGE_SCN_MEM_DISCARDABLE;

        let has_flags = |v: pe::SectionFlags| -> bool { flags.contains(v) };
        let has_oflags = |v: pe::SectionFlags| -> bool { oflags.contains(v) };

        if has_flags(pe::IMAGE_SCN_LNK_INFO) {
            // Linker Options (.drectve)
            if group_name == ".drectve" {
                return SectionCategory::LinkerOptions;
            }

            if group_name == ".cormeta" {
                return SectionCategory::ClrMetadata;
            }

            return SectionCategory::Other;
        }

        if has_flags(pe::IMAGE_SCN_GPREL) {
            if has_flags(bss | r | w) && group_name == ".sbss" {
                return SectionCategory::GPRelUninitialized;
            }
            if has_flags(data | r | w) && group_name == ".sdata" {
                return SectionCategory::GPRelInitialized;
            }
            if has_flags(data | r) && group_name == ".srdata" {
                return SectionCategory::GPRelReadOnly;
            }
            return SectionCategory::Other;
        }

        // Code (.text)
        if has_oflags(code | r | x) && group_name == ".text" {
            return SectionCategory::Code;
        }

        // Initialized data (.data)
        if has_oflags(data | r | w) && group_name == ".data" {
            return SectionCategory::InitializedData;
        }

        // Uninitialized data (.bss)
        if has_oflags(bss | r | w) && group_name == ".bss" {
            return SectionCategory::UninitializedData;
        }

        // Read only (.rdata)
        if has_oflags(data | r) && group_name == ".rdata" {
            return SectionCategory::ReadOnlyData;
        }

        // Exception (.pdata)
        if has_oflags(data | r) && group_name == ".pdata" {
            return SectionCategory::Exception;
        }

        // Unwind (.xdata)
        if has_oflags(data | r) && group_name == ".xdata" {
            return SectionCategory::ExceptionUnwind;
        }

        // Debug Symbols (.debug$S)
        if has_oflags(discard | data | r) && group_name == ".debug$S" {
            return SectionCategory::DebugSymbols;
        }

        // Import tables (.idata)
        if has_oflags(data | r | w) && group_name == ".idata" {
            return SectionCategory::ImportTables;
        }

        // TLS (.tls)
        if has_oflags(data | r | w) && group_name == ".tls" {
            return SectionCategory::Tls;
        }

        if has_oflags(discard | data | r) && group_name == ".debug$P" {
            return SectionCategory::PrecompiledDebugTypes;
        }

        if has_oflags(discard | data | r) && group_name == ".debug$T" {
            return SectionCategory::DebugTypes;
        }

        if has_oflags(data | r) && group_name == ".rsrc" {
            return SectionCategory::ResourceDirectory;
        }

        Self::Other
    }
}

/// A section alignment value represented in log2 form.
///
/// The value stored is `log2(a)` where `a` is the real alignment value. This
/// representation of section alignment makes it easier to convert between the
/// real alignment value and the alignment value inside the characteristic flags
/// of a section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P2Align(u8);

impl P2Align {
    /// Creates a new [`P2Align`] value with the specified alignment.
    ///
    /// Alignment values of 0 are treated as 1.
    ///
    /// # Panics
    /// This will panic if the alignment value is not a power of 2 between 0
    /// and 8192 inclusive.
    pub fn new(align: u32) -> Self {
        assert!(align <= 8182, "P2Align value must be >= 0 and <= 8192");
        if align == 0 {
            Self(0)
        } else {
            assert!(
                align.is_power_of_two(),
                "P2Align value must be a power of 2"
            );
            Self(align.ilog2() as u8)
        }
    }

    /// Creates a new [`P2Align`] value that holds an alignment of 1
    pub const fn zeroed() -> Self {
        Self(0)
    }

    /// Returns the alignment value
    pub fn value(&self) -> u32 {
        1 << self.0
    }
}

impl From<pe::SectionFlags> for P2Align {
    fn from(value: pe::SectionFlags) -> Self {
        if value.contains(pe::IMAGE_SCN_TYPE_NO_PAD) {
            Self::zeroed()
        } else {
            let value = value.align().0 >> IMAGE_SCN_ALIGN_SHIFT;
            if value > 0 {
                Self((value - 1) as u8)
            } else {
                Self(0)
            }
        }
    }
}

impl From<P2Align> for pe::SectionFlags {
    fn from(value: P2Align) -> Self {
        pe::SectionFlags::default().with_align(pe::SectionFlags(value.value()))
    }
}

/// BFS traversal over sections with associative edges
pub struct AssociativeBfs<'arena, 'data> {
    queue: VecDeque<&'arena SectionNode<'arena, 'data>>,
    visited: HashSet<u64>,
}

impl<'arena, 'data> Iterator for AssociativeBfs<'arena, 'data> {
    type Item = &'arena SectionNode<'arena, 'data>;

    fn next(&mut self) -> Option<Self::Item> {
        let next_section = self.queue.pop_front()?;

        for edge in next_section.associative_edges() {
            let target = edge.target();
            let mut h = DefaultHasher::new();
            std::ptr::hash(target, &mut h);
            if self.visited.insert(h.finish()) {
                self.queue.push_back(target);
            }
        }

        Some(next_section)
    }
}

/// DFS traversal over reachable sections.
#[derive(Default)]
pub struct ReachableDfs<'arena, 'data> {
    stack: VecDeque<&'arena SectionNode<'arena, 'data>>,
    visited: HashSet<u64>,
}

impl<'arena, 'data> ReachableDfs<'arena, 'data> {
    /// Creates a new empty [`ReachableDfs`] with the specified capacity.
    ///
    /// The list of section nodes to visit should be added before performing the
    /// DFS traversal.
    pub fn with_capacity(capacity: usize) -> ReachableDfs<'arena, 'data> {
        Self {
            stack: VecDeque::with_capacity(capacity),
            visited: HashSet::with_capacity(capacity),
        }
    }

    /// Returns the number of nodes left in the visit stack.
    ///
    /// This is not the number of nodes that need to be visited since the stack
    /// may include already visited nodes.
    pub fn remaining(&self) -> usize {
        self.stack.len()
    }

    /// Adds a section node to visit during the DFS traversal.
    pub fn visit(&mut self, section: &'arena SectionNode<'arena, 'data>) {
        self.stack.push_front(section);
    }
}

impl<'arena, 'data> Iterator for ReachableDfs<'arena, 'data> {
    type Item = &'arena SectionNode<'arena, 'data>;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(next_section) = self.stack.pop_back() {
            let mut h = DefaultHasher::new();
            std::ptr::hash(next_section, &mut h);
            if self.visited.insert(h.finish()) {
                self.stack.reserve(next_section.adjacent_sections().count());
                self.stack.extend(next_section.adjacent_sections());
                return Some(next_section);
            }
        }

        None
    }
}
