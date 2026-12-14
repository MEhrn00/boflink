use std::str::Utf8Error;

use anyhow::Context;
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

// TODO: Remove this since the changes added in
// https://github.com/gimli-rs/object/commit/119f48ace38d1cab8e5653489acde1452da8384b
// implements all of the needed features.
/// A short COFF member from import libraries.
#[derive(Debug, Clone)]
pub struct ImportFile<'a> {
    /// The imported symbol file machine
    pub machine: pe::Machine,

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
            machine: parsed.import_header().machine.get(object::LittleEndian),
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

// TODO: Change this to use [`object::pe::ImportObjectHeader::parse()`]
// since it correctly handles COFF big object file cases.
pub fn object_is_import_file(data: impl AsRef<[u8]>) -> bool {
    use std::mem::size_of_val;

    data.as_ref()
        .get(..size_of_val(&IMAGE_FILE_MACHINE_UNKNOWN))
        .is_some_and(|magic| magic == IMAGE_FILE_MACHINE_UNKNOWN.0.to_le_bytes())
}
