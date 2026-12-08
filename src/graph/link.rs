use std::{
    cell::OnceCell,
    collections::{HashMap, HashSet, LinkedList, hash_map},
    fmt::Write,
    hash::{DefaultHasher, Hasher},
};

use anyhow::{Context, anyhow, bail};
use indexmap::{IndexMap, IndexSet};
use log::warn;
use object::{
    ComdatKind, Object, ObjectSection, ObjectSymbol, SectionIndex,
    coff::{CoffFile, CoffHeader, ImageSymbol},
    pe,
};

use crate::{
    coff::{ImportFile, ImportName},
    context::{LinkerArena, display_machine},
    file_path::FilePath,
    graph::{
        edge::{WeakDefaultEdgeWeight, WeakDefaultSearch},
        node::{ImageScn, P2Align, SymbolName, SymbolNodeType},
    },
};

use super::{
    BuiltLinkGraph,
    cache::LinkGraphCache,
    edge::{
        AssociativeSectionEdgeWeight, DefinitionEdgeWeight, Edge, ImportEdgeWeight,
        RelocationEdgeWeight,
    },
    node::{CoffNode, LibraryNode, LibraryNodeWeight, SectionNode, SectionNodeData, SymbolNode},
};

/// The link graph.
pub struct LinkGraph<'a> {
    /// Graph arena allocator.
    pub(super) arena: &'a LinkerArena<'a>,

    /// Target architecture.
    pub(super) machine: u16,

    /// List of section nodes in the graph.
    pub(super) section_nodes: Vec<&'a SectionNode<'a, 'a>>,

    /// The node for the COMMON section.
    pub(super) common_section: OnceCell<&'a SectionNode<'a, 'a>>,

    /// Pseudo-COFF for holding metadata sections.
    pub(super) root_coff: &'a CoffNode<'a>,

    /// List of library nodes in the graph.
    pub(super) library_nodes: IndexMap<&'a str, &'a LibraryNode<'a, 'a>>,

    /// List of COFF nodes in the graph.
    pub(super) coff_nodes: IndexSet<&'a CoffNode<'a>>,

    /// The API node if it exists.
    pub(super) api_node: Option<&'a LibraryNode<'a, 'a>>,

    /// List of symbols with external storage class.
    pub(super) external_symbols: IndexMap<&'a str, &'a SymbolNode<'a, 'a>>,

    /// Local symbols without any definition (absolute/debug symbols)
    pub(super) extraneous_symbols: LinkedList<&'a SymbolNode<'a, 'a>>,

    /// Number of nodes in the graph.
    pub(super) node_count: usize,

    /// COFF insertion cache.
    pub(super) cache: LinkGraphCache<'a, 'a>,
}

impl<'a> LinkGraph<'a> {
    pub fn new(
        arena: &'a LinkerArena<'a>,
        machine: u16,
        section_count: usize,
        coff_count: usize,
        externals_count: usize,
        max_symbols: usize,
        max_sections: usize,
    ) -> Self {
        let root_coff = arena.coffs.alloc(CoffNode::new(FilePath::new("<root>")));
        Self {
            arena,
            machine,
            section_nodes: Vec::with_capacity(section_count),
            common_section: OnceCell::new(),
            library_nodes: IndexMap::new(),
            coff_nodes: IndexSet::with_capacity(coff_count),
            root_coff: &*root_coff,
            api_node: None,
            external_symbols: IndexMap::with_capacity(externals_count),
            extraneous_symbols: LinkedList::new(),
            cache: LinkGraphCache::with_capacity(max_symbols, max_sections),
            node_count: 0,
        }
    }

    /// Adds a COFF to the graph.
    pub fn add_coff<C: CoffHeader>(
        &mut self,
        path: FilePath<'a>,
        coff: &CoffFile<'a, &'a [u8], C>,
    ) -> anyhow::Result<()> {
        let machine = coff.coff_header().machine();
        if machine != self.machine {
            bail!(
                "invalid architecture '{}', expected '{:?}'",
                display_machine(machine),
                display_machine(self.machine),
            );
        }

        let coff_node = CoffNode::new(path);

        if self.coff_nodes.contains(&coff_node) {
            return Ok(());
        }

        let coff_node = self.arena.coffs.alloc(coff_node);
        self.node_count += 1;
        self.coff_nodes.insert(coff_node);

        let symbol_table = coff.coff_symbol_table();

        self.cache.clear();

        self.cache.reserve_sections(coff.coff_section_table().len());
        self.cache.reserve_symbols(coff.coff_symbol_table().len());
        let mut comdat_count = 0;

        for section in coff.sections() {
            let section_name = section.name()?;
            let coff_section = section.coff_section();

            let flags = coff_section.characteristics.get(object::LittleEndian);
            let flags = ImageScn::from_bits_retain(flags);

            let data = if flags.contains(ImageScn::CNT_UNINITIALIZED_DATA) {
                let size = coff_section.size_of_raw_data.get(object::LittleEndian);
                SectionNodeData::Uninitialized(size)
            } else {
                SectionNodeData::Initialized(section.data()?)
            };

            if flags.contains(ImageScn::LNK_COMDAT) {
                comdat_count += 1;
            }

            let section_node = self.arena.sections.alloc(SectionNode::new(
                section_name,
                flags,
                data,
                0,
                coff_node,
            ));

            self.node_count += 1;

            self.cache.insert_section(section.index(), section_node);
            if flags.contains(ImageScn::CNT_CODE) {
                self.cache
                    .insert_code_section(section.index(), section_node);
            }

            self.section_nodes.push(section_node);
        }

        self.cache.reserve_comdat_selections(comdat_count);

        for symbol in coff.symbols() {
            let symbol_name = symbol.name()?;
            let coff_symbol = symbol.coff_symbol();

            let graph_symbol = SymbolNode::try_from_symbol::<C>(
                SymbolName::new(symbol_name, self.machine == pe::IMAGE_FILE_MACHINE_I386),
                coff_symbol,
            )
            .with_context(|| format!("symbol '{}' at index {}", symbol_name, symbol.index()))?;

            let graph_symbol = if symbol.is_global() {
                *self
                    .external_symbols
                    .entry(symbol_name)
                    .and_modify(|existing| {
                        if symbol.is_definition() {
                            existing.set_type(coff_symbol.typ());
                        }
                    })
                    .or_insert_with(|| {
                        self.node_count += 1;
                        self.arena.symbols.alloc(graph_symbol)
                    })
            } else {
                self.node_count += 1;
                self.arena.symbols.alloc(graph_symbol)
            };

            self.cache.insert_symbol(symbol.index(), graph_symbol);

            let section_idx = match symbol.section_index() {
                Some(idx) => idx,
                None => {
                    if symbol.is_common() {
                        // Add a definition link for COMMON symbols to hold the
                        // symbol value
                        let common_section = *self.common_section.get_or_init(|| {
                            self.arena.sections.alloc(
                                SectionNode::new(
                                    "COMMON data",
                                    (ImageScn::CNT_UNINITIALIZED_DATA
                                        | ImageScn::MEM_READ
                                        | ImageScn::MEM_WRITE)
                                        .with_align(P2Align::new(match self.machine {
                                            pe::IMAGE_FILE_MACHINE_AMD64 => 8,
                                            pe::IMAGE_FILE_MACHINE_I386 => 4,
                                            o => unreachable!("attempt to create P2Align using unsupported machine {o:#x}"),
                                        })),
                                    SectionNodeData::Uninitialized(0),
                                    0,
                                    self.root_coff,
                                )
                            )
                        });

                        let definition_edge = self.arena.definitions.alloc(Edge::new(
                            graph_symbol,
                            common_section,
                            DefinitionEdgeWeight::new(coff_symbol.value(), ComdatKind::Unknown),
                        ));

                        graph_symbol.definitions().push_back(definition_edge);
                        common_section.definitions().push_back(definition_edge);
                    } else if symbol.is_local() {
                        self.extraneous_symbols.push_back(graph_symbol);
                    } else if coff_symbol.has_aux_weak_external() {
                        self.cache.add_weak_external(symbol.index());
                    }

                    continue;
                }
            };

            let graph_section = self.cache.get_section(section_idx).ok_or_else(|| {
                anyhow!(
                    "symbol '{}' at index {} references invalid section number {}",
                    symbol_name,
                    symbol.index(),
                    section_idx
                )
            })?;

            let mut definition_edge = Edge::new(
                graph_symbol,
                graph_section,
                DefinitionEdgeWeight::new(coff_symbol.value(), ComdatKind::Unknown),
            );

            if coff_symbol.has_aux_section() {
                let aux_section = symbol_table.aux_section(symbol.index())?;
                let mut checksum = aux_section.check_sum.get(object::LittleEndian);

                if graph_section.is_comdat() {
                    let selection = aux_section.selection;

                    // If this is a COMDAT to an associative section, add an
                    // associative edge from the section specified in the
                    // selection number to this section
                    if selection == pe::IMAGE_COMDAT_SELECT_ASSOCIATIVE {
                        let aux_section_number = aux_section.number.get(object::LittleEndian);

                        let associative_section_index = SectionIndex(aux_section_number as usize);
                        let associative_section = self
                            .cache
                            .get_section(associative_section_index)
                            .ok_or_else(|| {
                                anyhow!(
                                    "COMDAT symbol '{}' is missing associative section at {}",
                                    symbol_name,
                                    associative_section_index.0
                                )
                            })?;

                        associative_section
                            .associative_edges()
                            .push_back(self.arena.assocs.alloc(Edge::new(
                                associative_section,
                                graph_section,
                                AssociativeSectionEdgeWeight,
                            )));
                    } else {
                        let selection = match aux_section.selection {
                            pe::IMAGE_COMDAT_SELECT_ANY => ComdatKind::Any,
                            pe::IMAGE_COMDAT_SELECT_NODUPLICATES => ComdatKind::NoDuplicates,
                            pe::IMAGE_COMDAT_SELECT_SAME_SIZE => ComdatKind::SameSize,
                            pe::IMAGE_COMDAT_SELECT_EXACT_MATCH => ComdatKind::ExactMatch,
                            pe::IMAGE_COMDAT_SELECT_LARGEST => ComdatKind::Largest,
                            o => bail!(
                                "symbol '{}' at index {}: invalid COMDAT selection {o}",
                                symbol_name,
                                symbol.index()
                            ),
                        };
                        // Store the selection value for the leader symbol to
                        // handle
                        self.cache
                            .insert_comdat_leader_selection(section_idx, selection);
                    }
                }

                // Calculate the checksum value for the .rdata$zzz section since
                // it is used to dedup those sections in the output
                if graph_section.name().as_str() == ".rdata$zzz" && checksum == 0 {
                    // Calculate and set the auxiliary checksum value if needed
                    if let SectionNodeData::Initialized(data) = graph_section.data() {
                        // JamCRC
                        let mut h = crc32fast::Hasher::new_with_initial(!0);
                        h.update(data);
                        checksum = !h.finalize();
                    }
                }

                graph_section.replace_checksum(checksum);
            } else if symbol.is_global() && graph_section.is_comdat() {
                // This symbol is possibly the COMDAT leader for the section.
                // If the COMDAT section has no auxiliary section symbol, issue
                // an error.
                // If the entry is present but [`ComdatKind::Unknown`], the
                // leader was already handled.
                let selection_entry = self
                    .cache
                    .get_comdat_leader_selection(section_idx)
                    .ok_or_else(|| {
                        anyhow!(
                            "COMDAT leader '{}' at index {} missing aux section symbol",
                            symbol_name,
                            symbol.index()
                        )
                    })?;

                if *selection_entry != ComdatKind::Unknown {
                    // Add the COMDAT selection to the leader symbol's definition
                    // edge.
                    // Set the entry to `ComdatKind::Unknown` for marking the COMDAT as handled
                    definition_edge.weight_mut().selection =
                        std::mem::replace(selection_entry, ComdatKind::Unknown);
                }
            }

            let definition_edge = self.arena.definitions.alloc(definition_edge);

            // Link the definition to the symbol
            graph_symbol.definitions().push_back(definition_edge);

            // Link the definition to the section
            graph_section.definitions().push_back(definition_edge);
        }

        for symbol_idx in self.cache.iter_weak_externals() {
            let graph_symbol = self
                .cache
                .get_symbol(symbol_idx)
                .unwrap_or_else(|| unreachable!());

            let weak_aux = symbol_table
                .aux_weak_external(symbol_idx)
                .unwrap_or_else(|_| unreachable!());

            let default_symbol = self
                .cache
                .get_symbol(weak_aux.default_symbol())
                .ok_or_else(|| {
                    anyhow!(
                        "weak external symbol '{}' tag index {} references invalid section",
                        graph_symbol.name(),
                        weak_aux.default_symbol()
                    )
                })?;

            let weak_search = weak_aux.weak_search_type.get(object::LittleEndian);
            let weak_search = WeakDefaultSearch::try_from(weak_search).with_context(|| {
                format!("symbol '{}' at index {symbol_idx}", graph_symbol.name())
            })?;

            let default_edge = self.arena.weaks.alloc(Edge::new(
                graph_symbol,
                default_symbol,
                WeakDefaultEdgeWeight::new(weak_search),
            ));

            graph_symbol.weak_defaults().push_back(&*default_edge);
        }

        for section in coff.sections() {
            let graph_section = self
                .cache
                .get_section(section.index())
                .unwrap_or_else(|| unreachable!());

            for reloc in section.coff_relocations()? {
                let target_symbol = self.cache.get_symbol(reloc.symbol()).ok_or_else(|| {
                    anyhow!(
                        "{}+{:#x} relocation references invalid symbol index {}",
                        graph_section.name(),
                        reloc.virtual_address.get(object::LittleEndian),
                        reloc.symbol()
                    )
                })?;

                let reloc_edge = self.arena.relocs.alloc(Edge::new(
                    graph_section,
                    target_symbol,
                    RelocationEdgeWeight::new(
                        reloc.virtual_address.get(object::LittleEndian),
                        reloc.typ.get(object::LittleEndian),
                    ),
                ));

                graph_section.relocations().push_back(reloc_edge);
                target_symbol.references().push_back(reloc_edge);
            }
        }

        // Add associative edges to code sections to link them to the .pdata
        // section with the exception information.
        //
        // This is so that the associated .pdata section does not get discarded
        // if the code section is kept.
        for code_section in self.cache.iter_code_sections() {
            // If this is a non-COMDAT code section, add an associative edge to
            // the .pdata section which contains the exception information
            if !code_section.is_comdat()
                && let Some(pdata_section) = code_section.find_associated_pdata_section()
                && !code_section
                    .associative_edges()
                    .iter()
                    .any(|edge| edge.target().name().group_name() == ".pdata")
            {
                // Only add the associative edge if it does not already exist
                code_section
                    .associative_edges()
                    .push_back(self.arena.assocs.alloc(Edge::new(
                        code_section,
                        pdata_section,
                        AssociativeSectionEdgeWeight,
                    )));
            }
        }

        Ok(())
    }

    /// Returns an iterator over the names of the symbols which should be searched
    /// during archive symbol resolution
    pub fn archive_resolvable_externals(&self) -> impl Iterator<Item = &'a str> + use<'_, 'a> {
        self.external_symbols
            .iter()
            .filter_map(|(name, symbol)| symbol.is_archive_visible().then_some(*name))
    }

    /// Associates `symbol` as an API imported symbol with metadata from the
    /// specified [`ImportMember`].
    ///
    /// # Panics
    /// Panics if `symbol` does not exist.
    pub fn add_api_import(&mut self, symbol: &str, import: &ImportFile<'a>) -> anyhow::Result<()> {
        let api_node = *self.api_node.get_or_insert_with(|| {
            self.arena
                .libraries
                .alloc(LibraryNode::new(LibraryNodeWeight::new(import.dll)))
        });

        self.add_import_edge(symbol, api_node, import)
    }

    /// Associates `symbol` with the specified [`ImportMember`].
    ///
    /// # Panics
    /// Panics if `symbol` does not exist.
    pub fn add_library_import(
        &mut self,
        symbol: &str,
        import: &ImportFile<'a>,
    ) -> anyhow::Result<()> {
        let library_node = *self.library_nodes.entry(import.dll).or_insert_with(|| {
            self.arena
                .libraries
                .alloc(LibraryNode::new(LibraryNodeWeight::new(import.dll)))
        });

        self.add_import_edge(symbol, library_node, import)
    }

    fn add_import_edge(
        &mut self,
        symbol: &str,
        library: &'a LibraryNode<'a, 'a>,
        import: &ImportFile<'a>,
    ) -> anyhow::Result<()> {
        let symbol_node = self
            .external_symbols
            .get(symbol)
            .copied()
            .unwrap_or_else(|| panic!("symbol {symbol} does not exist"));

        if import.machine != self.machine {
            bail!(
                "invalid architecture '{:?}', expected '{:?}'",
                import.machine,
                display_machine(self.machine),
            );
        }

        let import_name = match import.import {
            ImportName::Name(name) => name,
            ImportName::Ordinal(o) => {
                warn!(
                    "found ordinal import value '{o}' for symbol \"{symbol}\". Linking public symbol name."
                );
                if import.machine == pe::IMAGE_FILE_MACHINE_I386 {
                    import.symbol.trim_start_matches('_')
                } else {
                    import.symbol
                }
            }
        };

        let import_edge = self.arena.imports.alloc(Edge::new(
            symbol_node,
            library,
            ImportEdgeWeight::new(SymbolName::new(
                import_name,
                self.machine == pe::IMAGE_FILE_MACHINE_I386,
            )),
        ));

        symbol_node.imports().push_back(import_edge);
        library.imports().push_back(import_edge);

        Ok(())
    }

    /// Finishes building the link graph.
    pub fn finish(self, ignored_unresolved: &HashSet<String>) -> Result<BuiltLinkGraph<'a>, ()> {
        let mut errored = false;

        for symbol in self.external_symbols.values().copied() {
            if symbol.is_undefined()
                && !symbol.references().is_empty()
                && !ignored_unresolved.contains(symbol.name().as_str())
            {
                errored = true;
                self.report_undefined(symbol, true);
            } else if symbol.is_duplicate() {
                errored = true;
                self.report_duplicate(symbol);
            } else if symbol.is_multiply_defined() {
                errored = true;
                self.report_multiply_defined(symbol);
            }
        }

        if errored {
            return Err(());
        }

        Ok(BuiltLinkGraph::new(self))
    }

    /// Finishes building the link graph and warns on unresolved symbols.
    ///
    /// Warnings are reported here so that they appear above errors in the
    /// printed output.
    pub fn finish_unresolved(
        self,
        ignored_unresolved: &HashSet<String>,
    ) -> Result<BuiltLinkGraph<'a>, ()> {
        let mut errored = false;

        for symbol in self.external_symbols.values().copied() {
            if symbol.is_undefined()
                && !symbol.references().is_empty()
                && !ignored_unresolved.contains(symbol.name().as_str())
            {
                self.report_undefined(symbol, false);
            } else if symbol.is_duplicate() {
                errored = true;
                self.report_duplicate(symbol);
            } else if symbol.is_multiply_defined() {
                errored = true;
                self.report_multiply_defined(symbol);
            }
        }

        if errored {
            return Err(());
        }

        Ok(BuiltLinkGraph::new(self))
    }

    fn report_undefined(&self, symbol: &SymbolNode, log_error: bool) {
        let mut buf = format!("undefined symbol: {}", symbol.name().quoted_demangle());

        let mut logged = 0;
        let mut references = symbol.symbol_references().peekable();
        while logged < 5 {
            let Some(reference) = references.next() else {
                break;
            };

            let reloc = reference.relocation();
            let section = reloc.source();
            let coff = section.coff();

            if reference.source_symbol().is_section_symbol() {
                if references.peek().is_some_and(|next_reference| {
                    next_reference.source_symbol().is_section_symbol()
                }) {
                    write!(
                        buf,
                        "\nreferenced by {coff}:({}+{:#x})",
                        section.name(),
                        reloc.weight().address()
                    )
                    .unwrap();
                    logged += 1;
                }
            } else {
                write!(
                    buf,
                    "\nreferenced by {coff}:({})",
                    reference.source_symbol().name().quoted_demangle()
                )
                .unwrap();
                logged += 1;
            }
        }

        let remaining = symbol.references().len().saturating_sub(logged);
        if remaining > 0 {
            write!(buf, "\nreferenced {remaining} more times").unwrap();
        }

        if log_error {
            log::error!("{buf}");
        } else {
            log::warn!("{buf}");
        }
    }

    fn report_duplicate(&self, symbol: &SymbolNode) {
        let mut buf = format!("duplicate symbol: {}", symbol.name().quoted_demangle());

        for definition in symbol.definitions().iter().take(5) {
            write!(buf, "\ndefined at {}", definition.target().coff()).unwrap();
        }

        let remaining = symbol.definitions().len().saturating_sub(5);
        if remaining > 0 {
            write!(buf, "\ndefined {remaining} more times").unwrap();
        }

        log::error!("{buf}");
    }

    fn report_multiply_defined(&self, symbol: &SymbolNode) {
        let mut buf = format!(
            "multiply defined symbol: {}",
            symbol.name().quoted_demangle()
        );

        for definition in symbol.definitions().iter().take(5) {
            write!(buf, "\ndefined at {}", definition.target().coff()).unwrap();
        }

        let remaining = symbol.definitions().len().saturating_sub(5);
        if remaining > 0 {
            write!(buf, "\ndefined {remaining} more times").unwrap();
        }

        log::error!("{buf}");
    }

    /// Writes out the GraphViz dot representation of this graph to the specified
    /// [`std::io::Write`]er.
    pub fn write_dot_graph(&self, mut w: impl std::io::Write) -> std::io::Result<()> {
        writeln!(w, "digraph {{")?;

        let pad = "    ";

        let mut idx_val = 0;
        let mut node_ids: HashMap<u64, u32> = HashMap::with_capacity(self.node_count);

        let mut section_flags = String::new();

        // Write out the section nodes and neighboring static symbol nodes.
        for section in self
            .section_nodes
            .iter()
            .copied()
            .chain(self.common_section.get().into_iter().copied())
        {
            let section_idx = idx_val;

            let mut h = DefaultHasher::new();
            std::ptr::hash(section, &mut h);
            let hid = h.finish();
            node_ids.insert(hid, section_idx);

            idx_val += 1;

            section_flags.clear();
            bitflags::parser::to_writer(
                &section.characteristics().without_align(),
                &mut section_flags,
            )
            .unwrap();

            writeln!(
                w,
                "{pad}{section_idx} [ label=\"{{ {name} | {coff_name} | {{ Size: {size:#x}\\l | Align: {align}\\l | Checksum: {checksum:#x}\\l }} | {{ {flags} }} }}\" shape=record ]",
                name = section.name(),
                coff_name = section.coff().path().display().file_names(),
                size = section.data().len(),
                align = section.alignment(),
                checksum = section.checksum(),
                flags = section_flags,
            )?;

            for symbol in section
                .relocations()
                .iter()
                .map(|edge| edge.target())
                .chain(section.definitions().iter().map(|edge| edge.source()))
                .filter(|symbol| !symbol.is_external())
            {
                let mut h = DefaultHasher::new();
                std::ptr::hash(symbol, &mut h);
                let hid = h.finish();

                if let hash_map::Entry::Vacant(e) = node_ids.entry(hid) {
                    let symbol_idx = idx_val;
                    idx_val += 1;

                    writeln!(w, "{pad}{symbol_idx} [ label=\"{}\" ]", symbol.name())?;
                    e.insert(symbol_idx);
                }
            }
        }

        let mut weak_default_edges = LinkedList::new();

        // Write out external symbols.
        for symbol in self.external_symbols.values().copied() {
            let mut h = DefaultHasher::new();
            std::ptr::hash(symbol, &mut h);
            let hid = h.finish();

            if let hash_map::Entry::Vacant(e) = node_ids.entry(hid) {
                let symbol_idx = idx_val;
                idx_val += 1;

                write!(w, "{pad}{symbol_idx} [ label=\"{}\"", symbol.name())?;

                if !(matches!(symbol.typ(), SymbolNodeType::Absolute(_))
                    || matches!(symbol.typ(), SymbolNodeType::Debug))
                    && (symbol.is_undefined()
                        || symbol.is_duplicate()
                        || symbol.is_multiply_defined())
                {
                    write!(w, " color=red")?;
                }

                writeln!(w, " ]")?;

                e.insert(symbol_idx);
            }

            weak_default_edges.extend(symbol.weak_defaults().iter());
        }

        // Write out unreferenced extraneous symbols.
        for symbol in self.extraneous_symbols.iter().copied() {
            if !symbol.references().is_empty() {
                continue;
            }

            let symbol_idx = idx_val;

            let mut h = DefaultHasher::new();
            std::ptr::hash(symbol, &mut h);
            let hid = h.finish();
            node_ids.insert(hid, symbol_idx);

            writeln!(w, "{pad}{symbol_idx} [ label=\"{}\" ]", symbol.name())?;

            idx_val += 1;
        }

        // Write out the library nodes.
        for library in self.library_nodes.values().copied() {
            let mut h = DefaultHasher::new();
            std::ptr::hash(library, &mut h);

            if let hash_map::Entry::Vacant(e) = node_ids.entry(h.finish()) {
                let library_idx = idx_val;
                idx_val += 1;

                writeln!(
                    w,
                    "{pad}{library_idx} [ label=\"{}\" shape=diamond ]",
                    library.name(),
                )?;

                e.insert(library_idx);
            }
        }

        let mut api_idx = None;

        // Write out the API node if it exists.
        if let Some(api_node) = self.api_node {
            let api_idx_val = idx_val;

            writeln!(
                w,
                "{pad}{api_idx_val} [ label=\"{}\" shape=triangle ]",
                api_node.name().trim_dll_suffix()
            )?;

            api_idx = Some(api_idx_val);
        }

        // Write out relocations, definitions and COMDAT associations.
        for section in self
            .section_nodes
            .iter()
            .copied()
            .chain(self.common_section.get().into_iter().copied())
        {
            let mut h = DefaultHasher::new();
            std::ptr::hash(section, &mut h);
            let hid = h.finish();
            let section_idx = node_ids.get(&hid).copied().unwrap();

            // Relocations
            for reloc in section.relocations().iter() {
                let target_symbol = reloc.target();
                let mut h = DefaultHasher::new();
                std::ptr::hash(target_symbol, &mut h);
                let hid = h.finish();
                let symbol_idx = node_ids.get(&hid).copied().unwrap();

                writeln!(
                    w,
                    "{pad}{section_idx} -> {symbol_idx} [ label=\"relocation (addr {:#x})\" ]",
                    reloc.weight().address(),
                )?;
            }

            // Definitions
            for definition in section.definitions().iter() {
                let target_symbol = definition.source();
                let mut h = DefaultHasher::new();
                std::ptr::hash(target_symbol, &mut h);
                let hid = h.finish();
                let symbol_idx = node_ids.get(&hid).copied().unwrap();

                write!(
                    w,
                    "{pad}{symbol_idx} -> {section_idx} [ label=\"defined at {:#x}",
                    definition.weight().address()
                )?;

                if let selection = definition.weight().selection()
                    && selection != ComdatKind::Unknown
                {
                    write!(w, " ({selection:?})")?;
                }

                write!(w, "\"")?;

                if target_symbol.is_duplicate() || target_symbol.is_multiply_defined() {
                    write!(w, " color=red")?;
                }

                writeln!(w, " ]")?;
            }

            // COMDAT associations
            for assocation in section.associative_edges().iter() {
                let target_section = assocation.target();
                let mut h = DefaultHasher::new();
                std::ptr::hash(target_section, &mut h);
                let hid = h.finish();
                let target_idx = node_ids.get(&hid).copied().unwrap();

                writeln!(
                    w,
                    "{pad}{section_idx} -> {target_idx} [ label=\"associative\" ]"
                )?;
            }
        }

        // Write out weak external default edges.
        for weak_edge in weak_default_edges {
            let source_symbol = weak_edge.source();
            let mut h = DefaultHasher::new();
            std::ptr::hash(source_symbol, &mut h);
            let hid = h.finish();
            let source_idx = node_ids.get(&hid).copied().unwrap();

            let target_symbol = weak_edge.target();
            let mut h = DefaultHasher::new();
            std::ptr::hash(target_symbol, &mut h);
            let hid = h.finish();
            let target_idx = node_ids.get(&hid).copied().unwrap();

            writeln!(
                w,
                "{pad}{source_idx} -> {target_idx} [ label=\"weak default ({:?})\" ]",
                weak_edge.weight().search()
            )?;
        }

        // Write out API import edges.
        if let Some(api_node) = self.api_node {
            let api_node_idx = api_idx.unwrap();

            for import in api_node.imports().iter() {
                let target_symbol = import.source();
                let mut h = DefaultHasher::new();
                std::ptr::hash(target_symbol, &mut h);
                let symbol_idx = node_ids.get(&h.finish()).copied().unwrap();

                writeln!(
                    w,
                    "{pad}{symbol_idx} -> {api_node_idx} [ label=\"import \\\"{}\\\"\" ]",
                    import.weight().import_name()
                )?;
            }
        }

        // Write out import edges.
        for library in self.library_nodes.values().copied() {
            let mut h = DefaultHasher::new();
            std::ptr::hash(library, &mut h);
            let library_idx = node_ids.get(&h.finish()).copied().unwrap();

            for import in library.imports().iter() {
                let target_symbol = import.source();
                let mut h = DefaultHasher::new();
                std::ptr::hash(target_symbol, &mut h);
                let symbol_idx = node_ids.get(&h.finish()).copied().unwrap();

                writeln!(
                    w,
                    "{pad}{symbol_idx} -> {library_idx} [ label=\"import \\\"{}\\\"\" ]",
                    import.weight().import_name(),
                )?;
            }
        }

        writeln!(w, "}}")?;

        Ok(())
    }
}
