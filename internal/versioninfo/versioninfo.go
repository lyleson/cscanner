// Package versioninfo builds the Windows VERSIONINFO resource the release
// binaries carry, so a built cscanner-agent.exe or cscanner-server.exe has a
// file version the MSI can read into its File table instead of a blank.
//
// The resource is emitted as a COFF object (a .syso file) rather than compiled
// from a .rc file, because the release toolchain is the Go toolchain plus WiX
// and nothing on it can compile a resource script. Go's linker has deliberate
// support for the object this package writes: one .rsrc section whose
// IMAGE_RESOURCE_DATA_ENTRY OffsetToData fields carry a relative-location
// (ADDR32NB) relocation against that section, which the linker rewrites with
// the section's RVA (cmd/link/internal/ld/pe.go, addpersrc). The addend of each
// relocation is the data's offset inside the section, so the linker's
// sectionRVA+addend is exactly the RVA the loader expects.
//
// A .syso is not part of the versioned artifact contract: it carries only the
// strings passed here, and it is generated per build by
// scripts/gen-versioninfo, which the packaging scripts run with the same
// version they inject into internal/buildinfo.
package versioninfo

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Info describes the product strings the resource carries. Name is the
// executable's base name without the .exe suffix; Arch is the GOARCH the object
// is produced for, which decides the COFF machine and relocation types.
type Info struct {
	Product     string
	Description string
	Name        string
	Arch        string
}

const (
	machine386   = 0x014c
	machineAMD64 = 0x8664
	machineARM64 = 0xaa64

	rel386Dir32NB    = 0x0007
	relAMD64Addr32NB = 0x0003
	relARM64Addr32NB = 0x0002

	// IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ. Go's loader accepts a
	// .rsrc section with exactly this pair (cmd/link/internal/loadpe), and it
	// must not be discardable or the loader drops the section and its relocations.
	sectionCharacteristics = 0x40000040

	// Resource directory offsets. Every entry in the tree holds an offset relative
	// to the start of the section, and the tree's shape fixes these positions.
	typeDirOffset   = 24 // after the root directory and its single entry
	nameDirOffset   = 48 // after the type directory and its single entry
	dataEntryOffset = 72 // after the name directory and its single entry
	dataStartOffset = 88 // after the data entry itself
	subdirectory    = 0x80000000

	// Section size and symbol table entries as the COFF writer lays them out.
	coffHeaderSize    = 20
	coffSectionSize   = 40
	coffSymbolSize    = 18
	coffRelocationLen = 10
	coffSymbolCount   = 2 // the section symbol plus its section-definition aux record

	rtVersion = 16         // RT_VERSION
	langID    = 0x0409     // en-US
	codePage  = 0x04b0     // Unicode
	stringKey = "040904b0" // language + code page, the StringTable key
	fileOS    = 0x00040004 // VOS_NT_WINDOWS32
	fileType  = 0x00000001 // VFT_APP
	fixedLen  = 13 * 4     // VS_FIXEDFILEINFO
	sigValue  = 0xFEEF04BD // VS_FFI_SIGNATURE
	strucVer  = 0x00010000 // VS_FFI_STRUCVERSION
	flagsMask = 0x0000003F // VS_FFI_FILEFLAGSMASK
)

// reloc is one COFF relocation: the offset in the section it patches and the
// addend the linker adds to the section's RVA.
type reloc struct {
	off int
	add uint32
}

// ParseVersion turns a version into the four 16-bit fields VS_FIXEDFILEINFO
// holds. The numeric prefix is used and any pre-release or build suffix is
// ignored, so 1.2.0, 1.2.0-rc1 and 1.2.0+build.7 all describe file version
// 1.2.0.0 while the string fields keep the version exactly as given.
func ParseVersion(version string) ([4]uint16, error) {
	var parts [4]uint16
	numeric := version
	if i := strings.IndexAny(numeric, "-+ "); i >= 0 {
		numeric = numeric[:i]
	}
	fields := strings.Split(numeric, ".")
	if len(fields) > len(parts) {
		return parts, fmt.Errorf("version %q has %d components; Windows file versions allow at most 4", version, len(fields))
	}
	for i, field := range fields {
		n, err := strconv.ParseUint(field, 10, 16)
		if err != nil {
			return parts, fmt.Errorf("version %q: component %q is not a number between 0 and 65535", version, field)
		}
		parts[i] = uint16(n)
	}
	return parts, nil
}

// Object returns the COFF object for the given version and product strings.
func Object(version string, info Info) ([]byte, error) {
	v, err := ParseVersion(version)
	if err != nil {
		return nil, err
	}
	if info.Name == "" {
		return nil, errors.New("the executable name is required: it becomes InternalName and OriginalFilename")
	}
	machine, relocType, ok := machineFor(info.Arch)
	if !ok {
		return nil, fmt.Errorf("unsupported architecture %q: use amd64, arm64 or 386", info.Arch)
	}
	blob, relocs := resource(version, v, info)
	return coff(machine, relocType, blob, relocs), nil
}

// WriteFile writes the object for the given version to path.
func WriteFile(path, version string, info Info) error {
	obj, err := Object(version, info)
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, obj, 0o644)
}

func machineFor(arch string) (machine, relocType uint16, ok bool) {
	switch arch {
	case "amd64":
		return machineAMD64, relAMD64Addr32NB, true
	case "arm64":
		return machineARM64, relARM64Addr32NB, true
	case "386":
		return machine386, rel386Dir32NB, true
	default:
		return 0, 0, false
	}
}

// resource returns the .rsrc section contents: the resource directory tree
// (type RT_VERSION, name 1, language en-US) and the VERSIONINFO block it points
// at, plus the relocation that turns the data entry's placeholder into an RVA.
//
// The tree's shape fixes the offsets below. Every entry offset in a resource
// directory is relative to the start of the section, so only the data entry's
// OffsetToData needs the linker.
func resource(version string, v [4]uint16, info Info) ([]byte, []reloc) {
	vi := versionBlob(version, v, info)
	blob := make([]byte, 0, dataStartOffset+len(vi))

	// Root: one entry, the resource type. Named entries stay empty because every
	// level here is identified by an integer ID.
	blob = u32(blob, 0) // Characteristics
	blob = u32(blob, 0) // TimeDateStamp
	blob = u16(blob, 0) // MajorVersion
	blob = u16(blob, 0) // MinorVersion
	blob = u16(blob, 0) // NumberOfNamedEntries
	blob = u16(blob, 1) // NumberOfIdEntries
	blob = u32(blob, rtVersion)
	blob = u32(blob, typeDirOffset|subdirectory)

	// Type directory: one entry, the resource name.
	blob = u32(blob, 0)
	blob = u32(blob, 0)
	blob = u16(blob, 0)
	blob = u16(blob, 0)
	blob = u16(blob, 0)
	blob = u16(blob, 1)
	blob = u32(blob, 1)
	blob = u32(blob, nameDirOffset|subdirectory)

	// Name directory: one entry, the language. Its OffsetToData is the data
	// entry, not another directory, so it carries no subdirectory bit.
	blob = u32(blob, 0)
	blob = u32(blob, 0)
	blob = u16(blob, 0)
	blob = u16(blob, 0)
	blob = u16(blob, 0)
	blob = u16(blob, 1)
	blob = u32(blob, langID)
	blob = u32(blob, dataEntryOffset)

	if len(blob) != dataEntryOffset {
		panic("versioninfo: resource directory layout moved")
	}

	// IMAGE_RESOURCE_DATA_ENTRY. OffsetToData is written here as the offset the
	// linker adds to the section RVA; it is unreadable as an RVA until linked.
	blob = u32(blob, dataStartOffset)
	relocs := []reloc{{off: dataEntryOffset, add: dataStartOffset}}
	blob = u32(blob, uint32(len(vi)))
	blob = u32(blob, codePage)
	blob = u32(blob, 0) // Reserved, must be zero

	return append(blob, vi...), relocs
}

// versionBlob renders VS_VERSIONINFO: the fixed file info plus the
// StringFileInfo table and the translation table.
func versionBlob(version string, v [4]uint16, info Info) []byte {
	ms := uint32(v[0])<<16 | uint32(v[1])
	ls := uint32(v[2])<<16 | uint32(v[3])

	fixed := u32(nil, sigValue)
	fixed = u32(fixed, strucVer)
	fixed = u32(fixed, ms) // dwFileVersionMS
	fixed = u32(fixed, ls) // dwFileVersionLS
	fixed = u32(fixed, ms) // dwProductVersionMS
	fixed = u32(fixed, ls) // dwProductVersionLS
	fixed = u32(fixed, flagsMask)
	fixed = u32(fixed, 0) // dwFileFlags
	fixed = u32(fixed, fileOS)
	fixed = u32(fixed, fileType)
	fixed = u32(fixed, 0) // dwFileSubtype
	fixed = u32(fixed, 0) // dwFileDateMS
	fixed = u32(fixed, 0) // dwFileDateLS
	if len(fixed) != fixedLen {
		panic("versioninfo: VS_FIXEDFILEINFO is not 52 bytes")
	}

	table := node(stringKey, 0, 1,
		stringNode("FileDescription", info.Description),
		stringNode("FileVersion", version),
		stringNode("InternalName", info.Name),
		stringNode("OriginalFilename", info.Name+".exe"),
		stringNode("ProductName", info.Product),
		stringNode("ProductVersion", version),
	)
	translation := node("Translation", 4, 0, append(u16(nil, langID), u16(nil, codePage)...))
	return node("VS_VERSION_INFO", fixedLen, 0, fixed,
		node("StringFileInfo", 0, 1, table),
		node("VarFileInfo", 0, 1, translation),
	)
}

// stringNode renders one String block: its value length counts UTF-16 code
// units including the terminator.
func stringNode(key, value string) []byte {
	return node(key, uint16(len(utf16.Encode([]rune(value)))+1), 1, utf16z(value))
}

// node assembles a VERSIONINFO block: header, key, padding, value, padding, then
// children. wLength covers the whole block, so it is patched once the children
// are in place.
func node(key string, valueLength, typ uint16, value []byte, children ...[]byte) []byte {
	b := make([]byte, 0, 64)
	b = u16(b, 0) // wLength, patched below
	b = u16(b, valueLength)
	b = u16(b, typ)
	b = append(b, utf16z(key)...)
	b = pad4(b)
	b = append(b, value...)
	b = pad4(b)
	for _, child := range children {
		b = append(b, child...)
	}
	if len(b) > 0xffff {
		panic("versioninfo: VERSIONINFO block exceeds the 16-bit wLength")
	}
	b[0], b[1] = byte(len(b)), byte(len(b)>>8)
	return b
}

// coff wraps the resource section in a COFF object with one section symbol and
// one relocation per data entry, which is the shape cmd/link/internal/loadpe
// reads from a .syso file.
func coff(machine, relocType uint16, blob []byte, relocs []reloc) []byte {
	dataOff := coffHeaderSize + coffSectionSize
	relocOff := dataOff + len(blob)
	symOff := relocOff + coffRelocationLen*len(relocs)

	out := make([]byte, 0, symOff+coffSymbolSize*coffSymbolCount+4)
	out = u16(out, machine)
	out = u16(out, 1) // NumberOfSections
	out = u32(out, 0) // TimeDateStamp: reproducible builds keep it zero
	out = u32(out, uint32(symOff))
	out = u32(out, coffSymbolCount)
	out = u16(out, 0) // SizeOfOptionalHeader
	out = u16(out, 0) // Characteristics

	name := make([]byte, 8)
	copy(name, ".rsrc")
	out = append(out, name...)
	out = u32(out, uint32(len(blob))) // VirtualSize
	out = u32(out, 0)                 // VirtualAddress, assigned by the linker
	out = u32(out, uint32(len(blob))) // SizeOfRawData
	out = u32(out, uint32(dataOff))   // PointerToRawData
	out = u32(out, uint32(relocOff))  // PointerToRelocations
	out = u32(out, 0)                 // PointerToLinenumbers
	out = u16(out, uint16(len(relocs)))
	out = u16(out, 0) // NumberOfLinenumbers
	out = u32(out, sectionCharacteristics)

	out = append(out, blob...)

	for _, r := range relocs {
		out = u32(out, uint32(r.off))
		out = u32(out, 0) // SymbolTableIndex: the .rsrc section symbol
		out = u16(out, relocType)
	}

	// The section symbol. StorageClass STATIC with Type 0 and a name starting
	// with '.' is what Go's loader treats as a section symbol, which is how the
	// relocation's target becomes the section itself.
	out = append(out, name...)
	out = u32(out, 0)    // Value
	out = u16(out, 1)    // SectionNumber
	out = u16(out, 0)    // Type
	out = append(out, 3) // IMAGE_SYM_CLASS_STATIC
	out = append(out, 1) // NumberOfAuxSymbols

	// Section definition aux record: length, relocation count, then zeroes.
	out = u32(out, uint32(len(blob)))
	out = u16(out, uint16(len(relocs)))
	out = u16(out, 0)    // NumberOfLinenumbers
	out = u32(out, 0)    // CheckSum
	out = u16(out, 0)    // Number
	out = append(out, 0) // Selection
	out = append(out, 0, 0, 0)

	// Empty string table, so a reader that walks past the symbols finds a
	// well-formed one instead of running off the end of the file.
	return u32(out, 4)
}

func u16(b []byte, v uint16) []byte { return append(b, byte(v), byte(v>>8)) }

func u32(b []byte, v uint32) []byte {
	return append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}

func pad4(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func utf16z(s string) []byte {
	units := utf16.Encode([]rune(s))
	b := make([]byte, 0, 2*len(units)+2)
	for _, u := range units {
		b = append(b, byte(u), byte(u>>8))
	}
	return append(b, 0, 0)
}
