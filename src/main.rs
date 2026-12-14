use std::{
    borrow::Cow,
    collections::HashSet,
    ffi::OsString,
    io::BufWriter,
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::{Context, Result, anyhow, bail};
use boflink_stdext::{path::PathExt, time::DurationExt};
use bstr::ByteSlice;
use log::{error, info, warn};
use object::{
    Object, ObjectSymbol,
    coff::{CoffFile, CoffHeader, Symbol},
    pe,
};
use os_str_bytes::OsStrBytesExt;
use typed_arena::Arena;

use crate::{
    archive::{LinkArchive, LinkArchiveMemberVariant},
    bofapi::ApiSymbols,
    cli::{
        CARGO_PKG_NAME, Cli, ColorChoice,
        PositionalArg::{
            self, Dynamic, Library, NoWholeArchive, PopState, PushState, Static, Value,
            WholeArchive,
        },
    },
    coff::InputCoffFile,
    context::{InputFlags, LinkContext, LinkerArena},
    directives::{LinkerDirective, parse_linker_directives},
    file_path::FilePath,
    file_search::FoundFile,
    graph::LinkGraph,
    linker::check_errored,
};

mod archive;
mod bofapi;
mod cli;
mod coff;
mod context;
mod directives;
mod file_path;
mod file_search;
mod graph;
mod linker;
mod logging;

#[cfg(windows)]
mod undname;

/// cli entrypoint
fn main() -> ExitCode {
    logging::init().unwrap();
    let logger = logging::logger();
    logger.set_colors(ColorChoice::Auto);
    logger.set_error_limit(20);
    if let Err(e) = try_main() {
        error!("{e:#}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Main program entrypoint
fn try_main() -> Result<()> {
    let cmdline = Cli::expand_response_files(std::env::args_os());
    let mut args = Cli::new();
    let res = args.try_update_from(cmdline.iter().skip(1));

    if args.options.verbose {
        info!("{}", args.render_version());
        log_cmdline(&cmdline);
    }

    if args.options.help {
        println!("{}", args.render_help(args.options.help_ignored));
        return Ok(());
    } else if args.options.version {
        println!("{}", args.render_version());
        return Ok(());
    } else if args.options.print_gcc_specs {
        print_gcc_specs();
        return Ok(());
    }

    args.emit_warnings();

    if let Err(e) = res {
        bail!("{e:#}");
    }

    let it = std::time::Instant::now();

    let print_timing = args.options.print_timing;
    let link_result = run_linker(args);

    let elapsed = std::time::Instant::now() - it;
    if print_timing {
        info!("link time: {}", elapsed.display());
    }

    link_result
}

/// Runs the linker with the command line arguments
fn run_linker(mut cli: Cli) -> anyhow::Result<()> {
    let positional_args = std::mem::take(&mut cli.positional);

    let arena = LinkerArena::default();
    let mut ctx = LinkContext::new(&arena, &mut cli.options);

    // Process the input files
    read_positional_args(&mut ctx, positional_args)?;

    // Ensure that the entrypoint is extracted from any archives
    ensure_entrypoint(&mut ctx);

    // Check for errors reading inputs
    check_errored();
    if ctx.input_coffs.is_empty() {
        bail!("no input files");
    }

    // Get target architecture for the linker
    let target_arch = identify_target_architecture(&ctx);
    match target_arch {
        pe::IMAGE_FILE_MACHINE_AMD64 | pe::IMAGE_FILE_MACHINE_I386 => (),
        o => {
            bail!(
                "cannot detect target architecture from input files: unknown or unsupported machine '{o}'",
            );
        }
    }

    // Read symbols from custom API or use the built-in Beacon API symbols
    read_api_symbols(&mut ctx, target_arch)?;

    // Build the graph
    let mut graph = alloc_link_graph(&ctx, target_arch);

    // Add COFFs to the link graph
    add_coff_inputs(&mut ctx, &mut graph);

    // Resolve symbols
    resolve_symbols(&mut ctx, &mut graph);

    // Dump the current state of the link graph
    dump_link_graph(&ctx, &graph);

    // Check for errors
    check_errored();

    // Finish building the link graph
    let ignored_symbols =
        HashSet::from_iter(std::mem::take(&mut ctx.options.ignore_unresolved_symbol));

    let finish_result = if ctx.options.warn_unresolved_symbols {
        graph.finish_unresolved(&ignored_symbols)
    } else {
        graph.finish(&ignored_symbols)
    };

    let mut graph = match finish_result {
        Ok(graph) => graph,
        Err(_) => {
            std::process::exit(1);
        }
    };

    // Run GC sections
    if ctx.options.gc_sections {
        graph.gc_sections(Some(&ctx.options.entry), ctx.options.require_defined.iter())?;

        if ctx.options.print_gc_sections {
            graph.print_discarded_sections();
        }
    }

    // Run merge bss
    if ctx.options.merge_bss {
        graph.merge_bss();
    }

    // Build the linked output from the graph
    let built = if ctx.options.merge_groups {
        graph.link_merge_groups()?
    } else {
        graph.link()?
    };

    let output = &mut cli.options.output;
    if cli.options.force_bof_suffix
        && output
            .extension()
            .is_none_or(|ext| ext.eq_ignore_ascii_case("exe") || ext.eq_ignore_ascii_case("dll"))
    {
        output.set_extension("bof");
    }
    std::fs::write(&cli.options.output, built).context("cannot write output file")?;
    Ok(())
}

fn read_positional_args<'a>(
    ctx: &mut LinkContext<'a>,
    args: Vec<PositionalArg>,
) -> anyhow::Result<()> {
    let mut flags = InputFlags::empty();
    let mut stack = Vec::new();

    for arg in args {
        match arg {
            Dynamic | Static => {
                flags.set(InputFlags::FIND_STATIC, matches!(arg, Static));
            }
            PopState => {
                flags = stack
                    .pop()
                    .ok_or_else(|| anyhow!("--pop-state missing previous --push-state"))?;
            }
            PushState => {
                stack.push(flags);
            }
            WholeArchive | NoWholeArchive => {
                flags.set(InputFlags::WHOLE_ARCHIVE, matches!(arg, WholeArchive));
            }
            Library(name) => {
                let name = &*ctx.arena.os_strings.alloc(name);
                if !ctx.unique.insert_library(name.as_os_str(), flags) {
                    continue;
                }

                let mut read_library = || {
                    let name = name.as_os_str();
                    let static_ = flags.contains(InputFlags::FIND_STATIC);
                    let find_error = || {
                        let msg = format_args!("unable to find library -l{}", name.display());
                        if static_ && !name.starts_with(":") {
                            format!(
                                "{msg}. Have you installed the static version of the {0} library?",
                                name.display()
                            )
                        } else {
                            format!("{msg}")
                        }
                    };

                    let FoundFile { path, buffer } = ctx
                        .searcher
                        .find_library(name, static_, pe::IMAGE_FILE_MACHINE_UNKNOWN)
                        .with_context(find_error)?;
                    trace_input(ctx.options.trace, || path.display());
                    let path = Path::new(ctx.arena.os_strings.alloc(path.into_os_string()));
                    let buffer = &*ctx.arena.buffers.alloc(buffer);
                    read_buffer(ctx, FilePath::new(path), buffer.as_slice(), flags)
                };

                if let Err(e) = read_library() {
                    error!("{e:#}");
                }
            }
            Value(value) => {
                let path = PathBuf::from(value).normalize_lexically_cpp();
                let path = Path::new(&*ctx.arena.os_strings.alloc(path.into_os_string()));
                if !ctx.unique.insert_path(path, flags) {
                    continue;
                }

                let mut read_value = || {
                    let buffer = open_path(&ctx.arena.buffers, path)?;
                    trace_input(ctx.options.trace, || path.display());
                    read_buffer(ctx, FilePath::new(path), buffer, flags)
                };

                if let Err(e) = read_value() {
                    error!("{e:#}");
                }
            }
        }
    }

    check_errored();
    Ok(())
}

fn read_buffer<'a>(
    ctx: &mut LinkContext<'a>,
    path: FilePath<'a>,
    buffer: &'a [u8],
    flags: InputFlags,
) -> anyhow::Result<()> {
    if object_is_archive(buffer) {
        if path.member().is_some() {
            warn!("{}: skipping archive member in archive", path.display());
            return Ok(());
        }

        let archive = LinkArchive::parse(path.path(), buffer)
            .with_context(|| format!("cannot parse {}", path.display()))?;

        if flags.contains(InputFlags::WHOLE_ARCHIVE) {
            read_archive_members(ctx, path.path(), archive)
                .with_context(|| format!("{}", path.display()))?;
        } else {
            ctx.lazy_archives.push(archive);
        }
    } else {
        let coff: CoffFile =
            CoffFile::parse(buffer).with_context(|| format!("cannot parse {}", path.display()))?;
        ctx.input_coffs.push(InputCoffFile::new(path, coff));
    }

    Ok(())
}

fn read_archive_members<'a>(
    ctx: &mut LinkContext<'a>,
    path: &'a Path,
    archive: LinkArchive<'a>,
) -> anyhow::Result<()> {
    for member in archive.coff_members() {
        let (member_name, coff) = member?;

        let file_path = FilePath::new(path).with_member(member_name);
        ctx.input_coffs.push(InputCoffFile::new(file_path, coff));
    }

    Ok(())
}

fn object_is_archive(buffer: &[u8]) -> bool {
    buffer
        .get(..object::archive::MAGIC.len())
        .is_some_and(|magic| magic == object::archive::MAGIC)
}

fn ensure_entrypoint<'a>(ctx: &mut LinkContext<'a>) {
    let entry_symbol = ctx.options.entry.as_str();
    for coff in &ctx.input_coffs {
        for symbol in coff.file.symbols() {
            if symbol.is_global()
                && symbol.is_definition()
                && symbol.name().is_ok_and(|name| name == entry_symbol)
            {
                return;
            }
        }
    }

    for archive in &ctx.lazy_archives {
        for symbol in archive.symbols() {
            let Ok(symbol) = symbol else {
                return;
            };
            if symbol.name() != entry_symbol {
                continue;
            }

            let Ok((member_name, LinkArchiveMemberVariant::Coff(coff_member))) = symbol.extract()
            else {
                return;
            };
            let file_path = archive.file_path().with_member(member_name);
            ctx.input_coffs
                .push(InputCoffFile::new(file_path, coff_member));
            return;
        }
    }
}

fn open_path<'a>(buffers: &'a Arena<Vec<u8>>, path: &Path) -> anyhow::Result<&'a [u8]> {
    let buffer = std::fs::read(path).with_context(|| format!("cannot open {}", path.display()))?;
    Ok(buffers.alloc(buffer))
}

fn identify_target_architecture(ctx: &LinkContext) -> pe::Machine {
    if let Some(machine) = ctx.options.machine {
        return machine.into();
    }
    for coff in &ctx.input_coffs {
        let machine = coff.file.coff_header().machine();
        if machine != pe::IMAGE_FILE_MACHINE_UNKNOWN {
            return machine;
        }
    }
    pe::IMAGE_FILE_MACHINE_UNKNOWN
}

fn read_api_symbols<'a>(ctx: &mut LinkContext<'a>, machine: pe::Machine) -> anyhow::Result<()> {
    ctx.api_symbols = if let Some(custom_api) = open_custom_api(ctx) {
        let (path, buffer) = custom_api?;
        let api_archive = LinkArchive::parse(path, buffer)
            .with_context(|| format!("cannot parse {}", path.display()))?;
        ApiSymbols::new(path, api_archive).with_context(|| format!("{}", path.display()))?
    } else {
        ApiSymbols::beacon(&ctx.arena.bump, machine)
    };
    Ok(())
}

fn open_custom_api<'a>(ctx: &mut LinkContext<'a>) -> Option<anyhow::Result<(&'a Path, &'a [u8])>> {
    ctx.options.custom_api.as_ref().map(|custom_api| {
        std::fs::read(custom_api)
            .map(|data| {
                let path = PathBuf::from(custom_api).normalize_lexically_cpp();
                let path = Path::new(ctx.arena.os_strings.alloc(path.into_os_string()));
                trace_input(ctx.options.trace, || custom_api.display());
                let buffer = &*ctx.arena.buffers.alloc(data);
                (path, buffer.as_slice())
            })
            .or_else(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    let FoundFile { path, buffer } = ctx
                        .searcher
                        .find_dynamic_library(custom_api.as_ref(), pe::IMAGE_FILE_MACHINE_UNKNOWN)
                        .with_context(|| {
                            format!("unable to find --custom-api: {}", custom_api.display())
                        })?;
                    let name = &*ctx.arena.os_strings.alloc(custom_api.to_owned());
                    ctx.unique.insert_library(name, InputFlags::empty());
                    let path = Path::new(&*ctx.arena.os_strings.alloc(path.into_os_string()));
                    trace_input(ctx.options.trace, || path.display());
                    return Ok((path, &*ctx.arena.buffers.alloc(buffer)));
                }
                Err(anyhow!("cannot open {}: {e}", custom_api.display()))
            })
    })
}

fn alloc_link_graph<'a>(ctx: &LinkContext<'a>, machine: pe::Machine) -> LinkGraph<'a> {
    let mut coffs = 0usize;
    let mut sections = 0usize;
    let mut symbols = 0usize;
    let mut externals = 0usize;
    let mut relocs = 0usize;
    let mut defs = 0usize;
    let mut max_symbols = 0;
    let mut max_sections = 0;

    for coff in &ctx.input_coffs {
        let coff = &coff.file;
        coffs += 1;
        let section_count = coff.coff_symbol_table().len();
        max_sections = max_sections.max(section_count);
        max_symbols = max_symbols.max(coff.coff_symbol_table().len());
        sections += section_count;
        for symbol in coff.symbols() {
            symbols += 1;
            if symbol.is_global() {
                externals += 1;
            }

            if symbol.is_definition() || symbol.coff_symbol().has_aux_section() {
                defs += 1;
            }
        }
        for section in coff.sections() {
            relocs += section
                .coff_relocations()
                .map(|relocs| relocs.len())
                .unwrap_or_default();
        }
    }

    ctx.arena.coffs.reserve_extend(coffs);
    ctx.arena.sections.reserve_extend(sections);
    ctx.arena.symbols.reserve_extend(symbols);
    ctx.arena.libraries.reserve_extend(ctx.lazy_archives.len());
    ctx.arena.definitions.reserve_extend(defs);
    ctx.arena.relocs.reserve_extend(relocs);
    LinkGraph::new(
        ctx.arena,
        machine,
        sections,
        coffs,
        externals,
        max_symbols,
        max_sections,
    )
}

fn add_coff_inputs<'a>(ctx: &mut LinkContext<'a>, graph: &mut LinkGraph<'a>) {
    let coffs = std::mem::take(&mut ctx.input_coffs);
    for coff in coffs {
        let InputCoffFile { path, file } = coff;
        if let Err(e) = add_coff_file(ctx, graph, path, file) {
            error!("{e:#}");
        }
    }
}

fn add_coff_file<'a>(
    ctx: &mut LinkContext<'a>,
    graph: &mut LinkGraph<'a>,
    path: FilePath<'a>,
    coff: CoffFile<'a>,
) -> anyhow::Result<()> {
    let drecvtes = parse_linker_directives(&ctx.arena.bump, &coff)
        .with_context(|| format!("cannot parse {}", path.display()))?;
    for directive in drecvtes {
        let LinkerDirective::Defaultlib(defaultlib) = directive else {
            continue;
        };
        let defaultlib = match defaultlib.to_os_str_lossy() {
            Cow::Borrowed(v) => v,
            Cow::Owned(v) => ctx.arena.os_strings.alloc(v).as_os_str(),
        };
        if !ctx.unique.insert_library(defaultlib, InputFlags::empty()) {
            continue;
        }

        let FoundFile { path, buffer } = ctx
            .searcher
            .find_dynamic_library(defaultlib, pe::IMAGE_FILE_MACHINE_UNKNOWN)
            .with_context(|| {
                format!(
                    "{}: unable to find library {}",
                    path.display(),
                    defaultlib.display()
                )
            })?;
        let path = Path::new(ctx.arena.os_strings.alloc(path.into_os_string()));
        trace_input(ctx.options.trace, || path.display());
        let buffer = ctx.arena.buffers.alloc(buffer);
        let archive = LinkArchive::parse(path, buffer.as_slice())
            .with_context(|| format!("{}: cannot parse {}", path.display(), path.display()))?;
        ctx.lazy_archives.push(archive);
    }

    graph.add_coff(path, &coff)
}

fn resolve_symbols<'a>(ctx: &mut LinkContext<'a>, graph: &mut LinkGraph<'a>) {
    loop {
        let resolvable_symbols = graph
            .archive_resolvable_externals()
            .filter(|symbol| !ctx.unresolved_symbols.contains(symbol))
            .collect::<Vec<_>>();

        // No resolvable symbols are left
        if resolvable_symbols.is_empty() {
            break;
        }

        for symbol_name in resolvable_symbols {
            match resolve_symbol(ctx, graph, symbol_name) {
                Ok(false) => {
                    ctx.unresolved_symbols.insert(symbol_name);
                }
                Err(e) => {
                    error!("{e:#}");
                }
                _ => (),
            }
        }
    }

    dump_link_graph(ctx, graph);
}

fn resolve_symbol<'a>(
    ctx: &mut LinkContext<'a>,
    graph: &mut LinkGraph<'a>,
    symbol_name: &'a str,
) -> anyhow::Result<bool> {
    if let Some(api_import) = ctx.api_symbols.get(symbol_name) {
        graph
            .add_api_import(symbol_name, api_import)
            .with_context(|| format!("{}", ctx.api_symbols.archive_path().display()))?;
        return Ok(true);
    }

    for i in 0..ctx.lazy_archives.len() {
        match resolve_symbol_from(ctx, graph, symbol_name, i) {
            Ok(true) => return Ok(true),
            Err(e) => {
                error!("{e:#}");
            }
            _ => (),
        };
    }

    Ok(false)
}

fn resolve_symbol_from<'a>(
    ctx: &mut LinkContext<'a>,
    graph: &mut LinkGraph<'a>,
    symbol_name: &'a str,
    archive_index: usize,
) -> anyhow::Result<bool> {
    let archive = &ctx.lazy_archives[archive_index];
    let Some((member_name, member)) = archive.extract_symbol(symbol_name)? else {
        return Ok(false);
    };

    match member {
        LinkArchiveMemberVariant::Coff(coff) => {
            add_coff_file(
                ctx,
                graph,
                archive.file_path().with_member(member_name),
                coff,
            )?;
        }
        LinkArchiveMemberVariant::Import(import_file) => {
            graph.add_library_import(symbol_name, &import_file)?;
        }
    }

    Ok(true)
}

fn trace_input<D>(trace_option: bool, f: impl FnOnce() -> D)
where
    D: std::fmt::Display,
{
    if trace_option {
        println!("{}", f());
    }
}

fn dump_link_graph(ctx: &LinkContext, graph: &LinkGraph) {
    let Some(path) = ctx.options.dump_link_graph.as_ref() else {
        return;
    };
    match std::fs::File::create(path) {
        Ok(f) => {
            if let Err(e) = graph.write_dot_graph(BufWriter::new(f)) {
                warn!("cannot write link graph: {e}");
            }
        }
        Err(e) => {
            warn!("cannot open {}: {e}", path.display());
        }
    }
}

fn log_cmdline(args: &[OsString]) {
    let args = args.iter().map(|s| s.to_string_lossy()).collect::<Vec<_>>();
    log::info!("command line: {}", args.join(" "));
}

fn print_gcc_specs() {
    let current_exe = std::env::current_exe()
        .map(|exe| exe.into_os_string())
        .unwrap_or_else(|_| OsString::from(CARGO_PKG_NAME));

    println!(
        "*startfile:\n\
        \n\n\
        *endfile:\n\
        \n\n\
        *linker:\n\
        {current_exe}",
        current_exe = current_exe.display()
    );
}
