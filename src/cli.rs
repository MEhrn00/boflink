use std::{
    collections::{HashSet, VecDeque},
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    process::Command,
};

use boflink_stdext::path::PathExt;
use indexmap::IndexSet;
use object::pe::{self, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386};
use os_str_bytes::OsStrBytesExt;

use crate::{
    bail,
    logging::{self, logger},
};
use anyhow::Context;

pub const CARGO_PKG_NAME: &str = env!("CARGO_PKG_NAME");
const CARGO_PKG_VERSION: &str = env!("CARGO_PKG_VERSION");
const CARGO_PKG_DESCRIPTION: &str = env!("CARGO_PKG_DESCRIPTION");
const CARGO_PKG_REPOSITORY: &str = env!("CARGO_PKG_REPOSITORY");
const GIT_SHORT_HASH: Option<&str> = option_env!("GIT_SHORT_HASH");

fn render_help(include_ignored: bool) -> String {
    const HELP_USAGE: &str = "[options] files...";
    const HELP_ARGUMENTS: &str = r#"
  files...                   Files to link
"#;

    const HELP_OPTIONS: &str = r#"
  --color[=<color>]          Deprecated alias for '--color-diagnostics'
  --color-diagnostics[=<color>]
                             Use colors in diagnostic messages [default: auto] [possible values: auto, always, never]
  --custom-api=<libname>     Custom API to use for the Beacon API [aliases: --api]
  --dump-link-graph=<file>   Write the link graph to <file>
  -e <symbol>, --entry=<symbol>
                             Name of the entrypoint symbol [default: go]
  --error-limit=<number>     Number of errors to print before exiting [default: 20]
  --force-bof-suffix         Force generation of output file with .bof suffix instead of .exe or .dll (default)
    --no-force-bof-suffix
  --gc-sections              Garbage collect unused sections
    --no-gc-sections
  --ignore-unresolved-symbol=<symbol>
                             Unresolved <symbol> will not cause an error or warning
  --keep-symbol=<symbol>     Alias for --require-defined
  -l <libname>, --library=<libname>
                             Search for the library <libname>
  -L <dir>, --library-path=<dir>
                             Add <dir> to the list of library search paths
  -m <emulation>             Set the target emulation [possible values: i386pep, i386pe]
  --merge-bss                Initialize the .bss section and merge it with the .data section
    --no-merge-bss
  --merge-groups             Combine grouped sections (default)
    --no-merge-groups
  --mingw64                  Query x86_64-w64-mingw32-gcc for its list of library search paths (deprecated)
  --mingw32                  Query i686-w64-mingw32-gcc for its list of library search paths (deprecated)
  -o <file>, --output=<file>
                             Path to write the output file [default: a.bof]
  --pop-state                Restore previously saved state of positional significant options
  --print-gcc-specs          Print out a GCC spec file for using boflink with GCC
  --print-gc-sections        Print sections discarded during '--gc-sections'
  --print-timing             Print timing information
  --push-state               Save the current state of positional significant options
  --require-defined=<symbol>
                             Ensure <symbol> is defined in the final output
  --sysroot=<dir>            Set the sysroot path
  --ucrt64                   Query x86_64-w64-mingw32ucrt-gcc for its list of library search paths (deprecated)
  --ucrt32                   Query i686-w64-mingw32ucrt-gcc for its list of library search paths (deprecated)
  --warn-unresolved-symbols  Report unresolved symbols as warnings
    --no-warn-unresolved-symbols
  --whole-archive            Include all objects from following archives
    --no-whole-archive
  -v, --verbose...           Increase logging verbosity
  -h, --help[=ignored]       Print help and exit
  -V, --version              Print version and exit
"#;

    const HELP_IGNORED_OPTIONS: &str = r#"
  --Bdynamic                 Ignored for GCC compatibility
  --Bstatic                  Ignored for GCC compatibility
  --dynamicbase              Ignored for Rust compatibility
    --disable-dynamicbase
  --enable-auto-image-base   Ignored for Rust compatibility
    --disable-auto-image-base
  -flto                      Ignored for GCC LTO option compatibility
    -fno-lto
  --high-entropy-va          Ignored for Rust compatibility
  --major-image-version=<number>
                             Ignored for CMake compatibility
  --minor-image-version=<number>
                             Ignored for CMake compatibility
  --nxcompat                 Ignored for Rust compatibility
  --out-implib=<file>        Ignored for CMake compatibility
  -plugin <plugin>           Ignored for GCC plugin compatibility
  -plugin-opt=<arg>          Ignored for GCC plugin compatibility
"#;

    let mut buf = String::new();
    let mut render = |fmt: std::fmt::Arguments| {
        std::fmt::write(&mut buf, fmt).unwrap();
    };

    let argv0 = std::env::args_os().next();

    let prog = argv0
        .as_ref()
        .map(|arg| arg.to_string_lossy())
        .unwrap_or_else(|| CARGO_PKG_NAME.into());

    render(format_args!(
        "{CARGO_PKG_DESCRIPTION}\n\
        Usage: {prog} {HELP_USAGE}\n\n\
        Arguments:\n\
        {arguments}\n\n\
        Options:\n\
        {options}\n\n",
        arguments = HELP_ARGUMENTS.trim_matches('\n'),
        options = HELP_OPTIONS.trim_matches('\n'),
    ));

    if include_ignored {
        render(format_args!(
            "Ignored Options:\n\
            {ignored}\n\n",
            ignored = HELP_IGNORED_OPTIONS.trim_matches('\n'),
        ));
    }

    render(format_args!(
        "Issues can be reported on Github: {CARGO_PKG_REPOSITORY}/issues"
    ));

    buf
}

#[derive(Debug, Default)]
pub struct Cli {
    pub positional: Vec<PositionalArg>,
    pub options: CliOptions,
    warnings: IndexSet<String>,
}

impl Cli {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn render_version(&self) -> String {
        if let Some(githash) = GIT_SHORT_HASH {
            format!("{CARGO_PKG_NAME} version {CARGO_PKG_VERSION} ({githash})")
        } else {
            format!("{CARGO_PKG_NAME} version {CARGO_PKG_VERSION}")
        }
    }

    pub fn render_help(&self, include_ignored: bool) -> String {
        render_help(include_ignored)
    }

    pub fn emit_warnings(&mut self) {
        for msg in std::mem::take(&mut self.warnings) {
            log::warn!("{msg}");
        }
    }

    pub fn expand_response_files(cmdline: impl Iterator<Item = OsString>) -> Vec<OsString> {
        let mut expanded = Vec::new();

        let mut args =
            VecDeque::from_iter(cmdline.map(|arg| argfile::Argument::parse(arg, argfile::PREFIX)));

        let mut visited: HashSet<PathBuf> = HashSet::new();
        let mut stack = Vec::new();
        while !args.is_empty() || !stack.is_empty() {
            let Some(arg) = args.pop_front() else {
                args = stack.pop().unwrap_or_else(|| unreachable!());
                continue;
            };

            match arg {
                argfile::Argument::PassThrough(arg) => {
                    expanded.push(arg);
                }
                argfile::Argument::Path(path) => {
                    if visited.contains(&path) {
                        continue;
                    }

                    visited.insert(path.clone());
                    let Ok(content) = std::fs::read_to_string(&path) else {
                        let mut resp_arg = OsString::from("@");
                        resp_arg.push(path.as_os_str());
                        args.push_front(argfile::Argument::PassThrough(resp_arg));
                        continue;
                    };

                    stack.push(std::mem::take(&mut args));
                    args.extend(argfile::parse_fromfile(&content, argfile::PREFIX));
                }
            }
        }

        expanded
    }

    pub fn try_update_from<I, T>(&mut self, mut arg_iter: I) -> crate::Result<()>
    where
        I: Iterator<Item = T>,
        T: Into<OsString>,
    {
        while let Some(arg) = arg_iter.next()
            && !self.options.help
            && !self.options.version
            && !self.options.print_gcc_specs
        {
            let arg = arg.into();

            if self.try_update_positional_from(&arg, arg_iter.by_ref())?
                || self
                    .options
                    .try_update_from(&arg, arg_iter.by_ref(), |args| {
                        if let Some(args_str) = args.as_str() {
                            if !self.warnings.contains(args_str) {
                                self.warnings.insert(args.to_string());
                            }
                        } else {
                            self.warnings.insert(args.to_string());
                        }
                    })?
            {
            } else {
                bail!("unknown argument: {}", arg.display());
            }
        }

        Ok(())
    }

    fn try_update_positional_from<I>(&mut self, arg: &OsStr, mut it: I) -> crate::Result<bool>
    where
        I: Iterator,
        <I as Iterator>::Item: Into<OsString>,
    {
        if let Some(value) = PositionalArg::parse(arg, it.by_ref()) {
            self.positional.push(value?);
        } else {
            let legacy_opt = |s| legacy_opt(s)(arg);
            let long_opt = |s| long_opt(s)(arg);
            let long_or_legacy = |s| long_opt(s) || legacy_opt(s);

            if !(long_or_legacy("Bstatic")
                || long_or_legacy("static")
                || long_or_legacy("dn")
                || long_or_legacy("non_shared")
                || long_or_legacy("Bdynamic")
                || long_or_legacy("dy")
                || long_or_legacy("call_shared"))
            {
                return Ok(false);
            }
        }

        Ok(true)
    }
}

/// Command line positional argument types
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PositionalArg {
    /// --pop-state
    PopState,

    /// --push-state
    PushState,

    /// --whole-archive
    WholeArchive,

    /// --no-whole-archive
    NoWholeArchive,

    /// Library input `-l, --library`
    Library(OsString),

    /// Non-option argument
    Value(OsString),
}

impl PositionalArg {
    fn parse<I>(value: &OsStr, mut args: I) -> Option<anyhow::Result<Self>>
    where
        I: Iterator,
        <I as Iterator>::Item: Into<OsString>,
    {
        let long_opt = |s| long_opt(s)(value);
        let mut anyval = |s1, s2| anyval(s1, s2)(value, args.by_ref());

        Some(Ok(if !value.starts_with("-") {
            PositionalArg::Value(value.to_owned())
        } else if let Some(name) = value.strip_prefix("-l")
            && !name.is_empty()
        {
            PositionalArg::Library(name.to_owned())
        } else if long_opt("pop-state") {
            PositionalArg::PopState
        } else if long_opt("push-state") {
            PositionalArg::PushState
        } else if long_opt("whole-archive") {
            PositionalArg::WholeArchive
        } else if long_opt("no-whole-archive") {
            PositionalArg::NoWholeArchive
        } else {
            let v = anyval("l", "library")?;
            match v {
                Ok(v) => PositionalArg::Library(v),
                Err(e) => return Some(Err(e)),
            }
        }))
    }
}

#[derive(Debug)]
pub struct CliOptions {
    pub auto_image_base: bool,
    pub custom_api: Option<OsString>,
    pub dump_link_graph: Option<PathBuf>,
    pub dynamicbase: bool,
    pub entry: String,
    pub force_bof_suffix: bool,
    pub merge_groups: bool,
    pub flto: bool,
    pub gc_sections: bool,
    pub high_entropy_va: bool,
    pub ignore_unresolved_symbol: Vec<String>,
    pub library_path: Vec<PathBuf>,
    pub machine: Option<Emulation>,
    pub major_image_version: u16,
    pub minor_image_version: u16,
    pub merge_bss: bool,
    pub nxcompat: bool,
    pub output: PathBuf,
    pub out_implib: Option<PathBuf>,
    pub plugin: Option<PathBuf>,
    pub plugin_opt: Vec<OsString>,
    pub print_gcc_specs: bool,
    pub print_gc_sections: bool,
    pub print_timing: bool,
    pub require_defined: Vec<String>,
    pub sysroot: Option<PathBuf>,
    pub warn_unresolved_symbols: bool,
    pub verbose: bool,
    pub help: bool,
    pub help_ignored: bool,
    pub version: bool,
}

impl std::default::Default for CliOptions {
    fn default() -> Self {
        Self {
            auto_image_base: false,
            custom_api: None,
            dump_link_graph: None,
            dynamicbase: false,
            entry: "go".into(),
            force_bof_suffix: true,
            merge_groups: true,
            flto: false,
            gc_sections: false,
            high_entropy_va: false,
            ignore_unresolved_symbol: Vec::new(),
            library_path: Vec::new(),
            machine: None,
            major_image_version: 0,
            minor_image_version: 0,
            merge_bss: false,
            nxcompat: false,
            output: "a.bof".into(),
            out_implib: None,
            plugin: None,
            plugin_opt: Vec::new(),
            print_gcc_specs: false,
            print_gc_sections: false,
            print_timing: false,
            require_defined: Vec::new(),
            sysroot: None,
            warn_unresolved_symbols: false,
            verbose: false,
            help: false,
            help_ignored: false,
            version: false,
        }
    }
}

impl CliOptions {
    fn try_update_from<I>(
        &mut self,
        arg: &OsStr,
        mut it: I,
        warn: impl FnOnce(std::fmt::Arguments),
    ) -> crate::Result<bool>
    where
        I: Iterator,
        <I as Iterator>::Item: Into<OsString>,
    {
        let long_bool = |s| long_bool(s)(arg);
        let long_opt = |s| long_opt(s)(arg);
        let short_opt = |c| short_opt(c)(arg);
        let anyopt = |c, s| anyopt(c, s)(arg);
        let mut anyval = |s1, s2| anyval(s1, s2)(arg, it.by_ref());

        if long_opt("enable-auto-image-base") {
            self.auto_image_base = true;
        } else if long_opt("disable-auto-image-base") {
            self.auto_image_base = false;
        } else if let Some(v) = anyval("color", "") {
            let v = v?;
            let colors = parse_color_choice(&v, true)
                .with_context(|| format!("unknown '--color-diagnostics' value: {}", v.display()))?;
            logger().set_colors(colors);
            warn(format_args!(
                "'--color' is deprecated and will be removed in a future release. Use '--color-diagnostics' instead"
            ));
        } else if long_opt("color-diagnostics") {
            logger().set_colors(ColorChoice::Auto);
        } else if let Some(v) = arg.strip_prefix("--color-diagnostics=") {
            logger().set_colors(parse_color_choice(v, true).with_context(|| {
                format!("unknown '--color-diagnostics' value: {}", v.display())
            })?);
        } else if let Some(v) = anyval("custom-api", "api") {
            self.custom_api = Some(v?);
        } else if let Some(v) = anyval("dump-link-graph", "") {
            self.dump_link_graph = Some(v?.into());
        } else if long_opt("dynamicbase") {
            self.dynamicbase = true;
        } else if long_opt("disable-dynamicbase") {
            self.dynamicbase = false;
        } else if let Some(v) = anyval("e", "entry") {
            self.entry = v?.to_string_lossy().to_string();
        } else if let Some(v) = anyval("error-limit", "") {
            logger().set_error_limit(
                v?.to_string_lossy()
                    .parse()
                    .ok()
                    .context("--error-limit value must be a number")?,
            );
        } else if arg == "-flto" {
            self.flto = true;
        } else if arg == "-fno-lto" {
            self.flto = false;
        } else if let Some(v) = long_bool("gc-sections") {
            self.gc_sections = v;
        } else if let Some(v) = long_bool("force-bof-suffix") {
            self.force_bof_suffix = v;
        } else if long_opt("high-entropy-va") {
            self.high_entropy_va = true;
        } else if let Some(v) = anyval("ignore-unresolved-symbol", "") {
            self.ignore_unresolved_symbol
                .extend(v?.to_string_lossy().split(',').map(|s| s.to_owned()));
        } else if let Some(dir) = arg.strip_prefix("-L")
            && !dir.is_empty()
        {
            self.library_path
                .push(Path::new(dir).normalize_lexically_cpp());
        } else if let Some(dir) = anyval("L", "library-path") {
            let v = dir?;
            self.library_path
                .push(Path::new(&v).normalize_lexically_cpp());
        } else if let Some(v) = anyval("m", "") {
            let v = v?;
            self.machine = Some(
                Emulation::parse(&v)
                    .with_context(|| format!("unknown emulation '-m' value: {}", v.display()))?,
            );
        } else if let Some(v) = anyval("major-image-version", "") {
            self.major_image_version = v?
                .to_str()
                .and_then(|s| s.parse::<u16>().ok())
                .with_context(|| {
                    format!(
                        "--major-image-version must be an integer between {}-{}",
                        u16::MIN,
                        u16::MAX
                    )
                })?;
        } else if let Some(v) = anyval("minor-image-version", "") {
            self.minor_image_version = v?
                .to_str()
                .and_then(|s| s.parse::<u16>().ok())
                .with_context(|| {
                    format!(
                        "--minor-image-version must be an integer between {}-{}",
                        u16::MIN,
                        u16::MAX
                    )
                })?;
        } else if let Some(v) = long_bool("merge-bss") {
            self.merge_bss = v;
        } else if let Some(v) = long_bool("merge-groups") {
            self.merge_groups = v;
        } else if long_opt("mingw64") {
            self.library_path
                .extend(query_gcc("x86_64-w64-mingw32-gcc")?);
            warn(format_args!(
                "'--mingw64' is deprecated and will be removed in a future release"
            ));
        } else if long_opt("mingw32") {
            self.library_path.extend(query_gcc("i686-w64-mingw32-gcc")?);
            warn(format_args!(
                "'--mingw32' is deprecated and will be removed in a future release"
            ));
        } else if long_opt("nxcompat") {
            self.nxcompat = true;
        } else if let Some(v) = anyval("o", "output") {
            self.output = v?.into();
        } else if let Some(v) = anyval("out-implib", "") {
            self.out_implib = Some(v?.into());
        } else if let Some(v) = anyval("plugin", "-plugin") {
            self.plugin = Some(v?.into());
        } else if let Some(v) = anyval("plugin-opt", "-plugin-opt") {
            self.plugin_opt.push(v?);
        } else if long_opt("print-gcc-specs") {
            self.print_gcc_specs = true;
        } else if long_opt("print-gc-sections") {
            self.print_gc_sections = true;
        } else if long_opt("print-timing") {
            self.print_timing = true;
        } else if let Some(v) = anyval("require-defined", "keep-symbol") {
            self.require_defined
                .extend(v?.to_string_lossy().split(',').map(|s| s.to_owned()));
        } else if let Some(v) = anyval("sysroot", "") {
            self.sysroot = Some(v?.into());
        } else if long_opt("ucrt64") {
            self.library_path
                .extend(query_gcc("x86_64-w64-mingw32ucrt-gcc")?);
            warn(format_args!(
                "'--ucrt64' is deprecated and will be removed in a future release"
            ));
        } else if long_opt("ucrt32") {
            self.library_path
                .extend(query_gcc("i686-w64-mingw32ucrt-gcc")?);
            warn(format_args!(
                "'--ucrt32' is deprecated and will be removed in a future release"
            ));
        } else if let Some(v) = long_bool("warn-unresolved-symbols") {
            self.warn_unresolved_symbols = v;
        } else if short_opt('v') {
            self.verbose = true;
            logging::set_max_level(logging::max_level().increment_severity());
        } else if let Some(vs) = arg.strip_prefix("-v")
            && vs.to_string_lossy().chars().all(|v| v == 'v')
        {
            self.verbose = true;
            let mut level = logging::max_level();
            for _ in 0..vs.len() + 1 {
                level = level.increment_severity();
            }
            logging::set_max_level(level);
        } else if long_opt("verbose") {
            self.verbose = true;
            logging::set_max_level(logging::max_level().increment_severity());
        } else if let Some(flag) = arg.strip_prefix("--help=")
            && flag.eq_ignore_ascii_case("ignored")
        {
            self.help = true;
            self.help_ignored = true;
        } else if anyopt('h', "help") {
            self.help = true;
        } else if anyopt('V', "version") {
            self.version = true;
        } else {
            return Ok(false);
        }

        Ok(true)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

/// Parses a string value into a [`ColorChoice`].
fn parse_color_choice(value: impl AsRef<OsStr>, ignore_case: bool) -> Option<ColorChoice> {
    let optmap = [
        ("auto", ColorChoice::Auto),
        ("always", ColorChoice::Always),
        ("never", ColorChoice::Never),
    ];

    let value = value.as_ref();

    if ignore_case
        && let Some(val) = optmap
            .iter()
            .find_map(|(name, val)| value.eq_ignore_ascii_case(name).then_some(*val))
    {
        Some(val)
    } else if !ignore_case
        && let Some(val) = optmap
            .iter()
            .find_map(|(name, val)| (*name == value).then_some(*val))
    {
        Some(val)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Emulation {
    I386Pep,
    I386Pe,
}

impl Emulation {
    fn parse(s: &OsStr) -> Option<Self> {
        if s.eq_ignore_ascii_case("i386pep") {
            Some(Emulation::I386Pep)
        } else if s.eq_ignore_ascii_case("i386pe") {
            Some(Emulation::I386Pe)
        } else {
            None
        }
    }

    pub fn into_machine(self) -> u16 {
        match self {
            Self::I386Pep => IMAGE_FILE_MACHINE_AMD64,
            Self::I386Pe => IMAGE_FILE_MACHINE_I386,
        }
    }
}

impl From<Emulation> for u16 {
    fn from(value: Emulation) -> Self {
        match value {
            Emulation::I386Pep => pe::IMAGE_FILE_MACHINE_AMD64,
            Emulation::I386Pe => pe::IMAGE_FILE_MACHINE_I386,
        }
    }
}

/// Queries the specified MinGW GCC executable for its list of library search
/// paths.
fn query_gcc(gcc: &str) -> anyhow::Result<Vec<PathBuf>> {
    let cmdline = || format!("{gcc} --print-search-dirs");

    let print_search_dirs = Command::new(gcc)
        .arg("--print-search-dirs")
        .output()
        .with_context(|| format!("cannot run '{}'", cmdline()))?;

    if !print_search_dirs.status.success() {
        if let Some(code) = print_search_dirs.status.code() {
            bail!("'{}' returned a non-zero exit code {code}", cmdline());
        } else {
            bail!("'{}' exited abruptly", cmdline());
        }
    }

    let stdout = std::str::from_utf8(&print_search_dirs.stdout)
        .with_context(|| format!("cannot decode '{}' output", cmdline()))?;

    let libraries = stdout.lines().find_map(|line| {
        let line = line.strip_prefix("libraries: ")?;
        Some(line.trim_start_matches("="))
    });

    let search_dirs = Vec::from_iter(libraries.into_iter().flat_map(|libraries| {
        std::env::split_paths(libraries).map(|p| p.normalize_lexically_cpp())
    }));

    Ok(search_dirs)
}

fn short_opt(name: char) -> impl for<'a> FnOnce(&'a OsStr) -> bool {
    move |arg| {
        arg.strip_prefix("-").is_some_and(|arg| {
            arg.len() == 1
                && *arg
                    .as_encoded_bytes()
                    .first()
                    .unwrap_or_else(|| unreachable!())
                    == name as u8
        })
    }
}

fn short_val<P>(name: char) -> impl for<'a> FnOnce(&'a OsStr, P) -> Option<crate::Result<OsString>>
where
    P: Iterator,
    <P as Iterator>::Item: Into<OsString>,
{
    move |arg, mut it| {
        if short_opt(name)(arg) {
            Some(
                it.next()
                    .map(Into::into)
                    .with_context(|| report_missing_value(arg)),
            )
        } else {
            None
        }
    }
}

fn long_opt(name: &str) -> impl for<'a> FnOnce(&'a OsStr) -> bool {
    move |arg| arg.strip_prefix("--").is_some_and(|arg| arg == name)
}

fn long_bool(name: &str) -> impl for<'a> FnOnce(&'a OsStr) -> Option<bool> {
    move |arg| {
        arg.strip_prefix("--").and_then(|arg| {
            if arg == name {
                Some(true)
            } else if arg.strip_prefix("no-").is_some_and(|arg| arg == name) {
                Some(false)
            } else {
                None
            }
        })
    }
}

fn long_val<P>(name: &str) -> impl for<'a> FnOnce(&'a OsStr, P) -> Option<crate::Result<OsString>>
where
    P: Iterator,
    <P as Iterator>::Item: Into<OsString>,
{
    move |arg, mut it| {
        if long_opt(name)(arg) {
            return Some(
                it.next()
                    .map(Into::into)
                    .with_context(|| report_missing_value(arg)),
            );
        } else if let Some((flag, val)) = arg.strip_prefix("--").and_then(|arg| arg.split_once("="))
            && name == flag
        {
            return Some(Ok(val.to_owned()));
        }

        None
    }
}

fn legacy_opt(name: &str) -> impl for<'a> FnOnce(&'a OsStr) -> bool {
    move |arg| arg.strip_prefix("-").is_some_and(|arg| arg == name)
}

fn legacy_val<P>(name: &str) -> impl for<'a> FnOnce(&'a OsStr, P) -> Option<crate::Result<OsString>>
where
    P: Iterator,
    <P as Iterator>::Item: Into<OsString>,
{
    move |arg, mut it| {
        if legacy_opt(name)(arg) {
            return Some(
                it.next()
                    .map(Into::into)
                    .with_context(|| report_missing_value(arg)),
            );
        } else if let Some((flag, val)) = arg.strip_prefix('-').and_then(|arg| arg.split_once("="))
            && name == flag
        {
            return Some(Ok(val.to_owned()));
        }

        None
    }
}

fn anyval<P>(
    s1: &str,
    s2: &str,
) -> impl for<'a> FnOnce(&'a OsStr, P) -> Option<crate::Result<OsString>>
where
    P: Iterator,
    <P as Iterator>::Item: Into<OsString>,
{
    move |arg, mut it| {
        let mut argval = |s: &str| {
            if s.len() == 1
                && let Some(v) = short_val(s.chars().next().unwrap())(arg, it.by_ref())
            {
                return Some(v);
            } else if let Some(v) = long_val(s)(arg, it.by_ref()) {
                return Some(v);
            } else if let Some(legacy_arg) = s.strip_prefix('-')
                && !legacy_arg.starts_with('-')
                && let Some(v) = legacy_val(legacy_arg)(arg, it.by_ref())
            {
                return Some(v);
            }
            None
        };

        if !s1.is_empty()
            && let Some(v) = argval(s1)
        {
            Some(v)
        } else if !s2.is_empty()
            && let Some(v) = argval(s2)
        {
            Some(v)
        } else {
            None
        }
    }
}

fn anyopt(short_: char, long_: &str) -> impl for<'a> FnOnce(&'a OsStr) -> bool {
    move |arg| short_opt(short_)(arg) || long_opt(long_)(arg)
}

fn report_missing_value(arg: &OsStr) -> String {
    format!("missing argument value for '{}'", arg.display())
}
