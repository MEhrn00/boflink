use std::str::Utf8Error;

use anyhow::{Context, bail};
use object::{
    coff::CoffFile,
    pe::{self, IMAGE_FILE_MACHINE_UNKNOWN},
};

use crate::file_path::FilePath;

pub struct InputCoffFile<'a> {
    pub path: FilePath<'a>,
    pub file: CoffFile<'a>,
}

impl<'a> InputCoffFile<'a> {
    pub fn new(path: FilePath<'a>, file: CoffFile<'a>) -> Self {
        Self { path, file }
    }
}

/// An exported name from a DLL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportName<'a> {
    /// The symbol is exported by the ordinal value.
    Ordinal(u16),

    /// The symbol is exported by the symbol name.
    Name(&'a str),
}

impl<'a> TryFrom<object::read::coff::ImportName<'a>> for ImportName<'a> {
    type Error = Utf8Error;

    fn try_from(value: object::read::coff::ImportName<'a>) -> Result<Self, Self::Error> {
        Ok(match value {
            object::coff::ImportName::Ordinal(o) => Self::Ordinal(o),
            object::coff::ImportName::Name(name) => Self::Name(std::str::from_utf8(name)?),
        })
    }
}

/// The type of symbol being imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImportType {
    /// The symbol is for executable code.
    Code,

    /// The symbol is for misc data.
    Data,

    /// The symbol is a constant value.
    Const,
}

impl From<object::read::coff::ImportType> for ImportType {
    fn from(value: object::read::coff::ImportType) -> Self {
        match value {
            object::coff::ImportType::Code => Self::Const,
            object::coff::ImportType::Data => Self::Data,
            object::coff::ImportType::Const => Self::Const,
        }
    }
}

/// A short COFF member from import libraries.
#[derive(Debug, Clone)]
pub struct ImportFile<'a> {
    /// The imported symbol file machine
    pub machine: u16,

    /// The public symbol name.
    pub symbol: &'a str,

    /// The name of the DLL the symbol is from.
    pub dll: &'a str,

    /// The name exported from the DLL.
    pub import: ImportName<'a>,

    /// The type of import.
    pub typ: ImportType,
}

impl<'a> std::default::Default for ImportFile<'a> {
    fn default() -> Self {
        Self {
            machine: pe::IMAGE_FILE_MACHINE_UNKNOWN,
            symbol: "",
            dll: "",
            import: ImportName::Ordinal(0),
            typ: ImportType::Code,
        }
    }
}

impl<'a> ImportFile<'a> {
    pub fn parse(data: &'a [u8]) -> anyhow::Result<Self> {
        let parsed = object::read::coff::ImportFile::parse(data)?;
        Ok(Self {
            machine: arch_to_machine(parsed.architecture())?,
            symbol: std::str::from_utf8(parsed.symbol())
                .context("symbol field value could not be parsed")?,
            dll: std::str::from_utf8(parsed.dll())
                .context("DLL field value could not be parsed")?,
            import: parsed
                .import()
                .try_into()
                .context("import field value could not be parsed")?,
            typ: parsed.import_type().into(),
        })
    }
}

pub fn arch_to_machine(arch: object::Architecture) -> anyhow::Result<u16> {
    Ok(match arch {
        object::Architecture::Unknown => pe::IMAGE_FILE_MACHINE_UNKNOWN,
        object::Architecture::X86_64 => pe::IMAGE_FILE_MACHINE_AMD64,
        object::Architecture::I386 => pe::IMAGE_FILE_MACHINE_I386,
        object::Architecture::Aarch64 => pe::IMAGE_FILE_MACHINE_ARM64,
        object::Architecture::Arm => pe::IMAGE_FILE_MACHINE_ARM,
        o => bail!("invalid or unsupported architecture '{o:?}'"),
    })
}

pub fn object_is_import_file(data: impl AsRef<[u8]>) -> bool {
    use std::mem::size_of_val;

    data.as_ref()
        .get(..size_of_val(&IMAGE_FILE_MACHINE_UNKNOWN))
        .is_some_and(|magic| magic == IMAGE_FILE_MACHINE_UNKNOWN.to_le_bytes())
}
