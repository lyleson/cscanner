package versioninfo

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"unicode/utf16"
)

var (
	errShortBlock = errors.New("versioninfo: block ends inside its header or key")
	errBadLength  = errors.New("versioninfo: wLength does not fit the block")
	errUnaligned  = errors.New("versioninfo: block length is not a multiple of 4")
)

func decodeUTF16Raw(units []uint16) string { return string(utf16.Decode(units)) }

func TestParseVersion(t *testing.T) {
	ok := map[string][4]uint16{
		"1.2.0":         {1, 2, 0, 0},
		"1.2":           {1, 2, 0, 0},
		"1.2.3.4":       {1, 2, 3, 4},
		"1.2.0-rc1":     {1, 2, 0, 0},
		"1.2.0+build.7": {1, 2, 0, 0},
		"65535.0.0":     {65535, 0, 0, 0},
	}
	for in, want := range ok {
		got, err := ParseVersion(in)
		if err != nil {
			t.Errorf("ParseVersion(%q): unexpected error %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("ParseVersion(%q) = %v, want %v", in, got, want)
		}
	}
	for _, in := range []string{"", "dev", "1.2.0.1.2", "1.70000.0", "1.x.0", "-1.0.0"} {
		if _, err := ParseVersion(in); err == nil {
			t.Errorf("ParseVersion(%q) accepted a version it cannot express in VS_FIXEDFILEINFO", in)
		}
	}
}

func TestObjectRefusesIncompleteInfo(t *testing.T) {
	if _, err := Object("1.0.0", Info{Name: ""}); err == nil {
		t.Error("Object accepted an empty executable name, which InternalName and OriginalFilename need")
	}
	if _, err := Object("1.0.0", Info{Name: "cscanner-agent", Arch: "mips"}); err == nil {
		t.Error("Object accepted an architecture it has no COFF machine or relocation type for")
	}
}

// TestObjectShape checks the COFF object against the shape Go's linker requires
// of a .rsrc section: the name, the initialized-data/read characteristics, a
// STATIC section symbol, and one ADDR32NB relocation whose addend is the
// resource data's offset inside the section.
func TestObjectShape(t *testing.T) {
	for _, tc := range []struct {
		arch          string
		machine, rtyp uint16
	}{
		{"amd64", 0x8664, 0x0003},
		{"arm64", 0xaa64, 0x0002},
		{"386", 0x014c, 0x0007},
	} {
		obj, err := Object("1.2.0", Info{Product: "CScanner", Description: "CScanner Agent", Name: "cscanner-agent", Arch: tc.arch})
		if err != nil {
			t.Fatalf("%s: Object: %v", tc.arch, err)
		}
		f, err := pe.NewFile(bytes.NewReader(obj))
		if err != nil {
			t.Fatalf("%s: the object does not parse as COFF: %v", tc.arch, err)
		}
		if got := f.Machine; got != tc.machine {
			t.Errorf("%s: machine is %#x, want %#x", tc.arch, got, tc.machine)
		}
		if f.NumberOfSections != 1 {
			t.Fatalf("%s: %d sections, want exactly the .rsrc section", tc.arch, f.NumberOfSections)
		}
		s := f.Sections[0]
		if s.Name != ".rsrc" {
			t.Errorf("%s: section is %q; the linker only collects resources from .rsrc or .rsrc$xx", tc.arch, s.Name)
		}
		if s.Characteristics != 0x40000040 {
			t.Errorf("%s: characteristics are %#x, want CNT_INITIALIZED_DATA|MEM_READ and not MEM_DISCARDABLE", tc.arch, s.Characteristics)
		}
		data, err := s.Data()
		if err != nil {
			t.Fatalf("%s: reading the section: %v", tc.arch, err)
		}
		if len(data) != int(s.Size) || int(s.Size) != int(s.VirtualSize) {
			t.Errorf("%s: section sizes disagree: data %d, raw %d, virtual %d", tc.arch, len(data), s.Size, s.VirtualSize)
		}
		if s.NumberOfRelocations != 1 {
			t.Fatalf("%s: %d relocations, want one per resource data entry", tc.arch, s.NumberOfRelocations)
		}

		// The data entry's OffsetToData placeholder must hold the data's offset in
		// the section, which is the addend the linker adds to the section RVA.
		entry := dataEntryOffset
		got := binary.LittleEndian.Uint32(data[entry:])
		if int(got) != dataStartOffset {
			t.Errorf("%s: the data entry's addend is %d, want the data offset %d", tc.arch, got, dataStartOffset)
		}

		rel := obj[int(s.PointerToRelocations):]
		if va := binary.LittleEndian.Uint32(rel); int(va) != entry {
			t.Errorf("%s: the relocation patches offset %d, want the data entry at %d", tc.arch, va, entry)
		}
		if idx := binary.LittleEndian.Uint32(rel[4:]); idx != 0 {
			t.Errorf("%s: the relocation targets symbol %d, want the .rsrc section symbol at 0", tc.arch, idx)
		}
		if typ := binary.LittleEndian.Uint16(rel[8:]); typ != tc.rtyp {
			t.Errorf("%s: the relocation type is %#x, want %#x", tc.arch, typ, tc.rtyp)
		}

		sym := f.COFFSymbols[0]
		if name := strings.TrimRight(string(sym.Name[:]), "\x00"); name != ".rsrc" {
			t.Errorf("%s: symbol 0 is %q, want the .rsrc section symbol", tc.arch, name)
		}
		if sym.StorageClass != 3 || sym.Type != 0 || sym.Value != 0 || sym.SectionNumber != 1 {
			t.Errorf("%s: symbol 0 is class %d type %d value %d section %d; the linker treats STATIC/0/'<dot>name' as a section symbol",
				tc.arch, sym.StorageClass, sym.Type, sym.Value, sym.SectionNumber)
		}
		if sym.NumberOfAuxSymbols != 1 {
			t.Errorf("%s: the section symbol has %d aux records, want its section definition", tc.arch, sym.NumberOfAuxSymbols)
		}
	}
}

// TestVersionBlob checks every block in the resource the linker will expose as
// RT_VERSION, so a malformed resource fails here rather than on a Windows host
// with an empty file version.
func TestVersionBlob(t *testing.T) {
	obj, err := Object("1.2.3", Info{Product: "CScanner", Description: "CScanner Agent", Name: "cscanner-agent", Arch: "amd64"})
	if err != nil {
		t.Fatalf("Object: %v", err)
	}
	f, err := pe.NewFile(bytes.NewReader(obj))
	if err != nil {
		t.Fatalf("parsing the object: %v", err)
	}
	data, err := f.Sections[0].Data()
	if err != nil {
		t.Fatalf("reading the section: %v", err)
	}
	blob := data[dataStartOffset:]

	root, rest, err := parseNode(blob)
	if err != nil {
		t.Fatalf("parsing VS_VERSIONINFO: %v", err)
	}
	if len(rest) != 0 {
		t.Errorf("%d trailing bytes after VS_VERSIONINFO", len(rest))
	}
	if root.key != "VS_VERSION_INFO" || root.typ != 0 || root.valueLength != 52 {
		t.Fatalf("root block is key %q type %d valueLength %d, want VS_VERSION_INFO/0/52", root.key, root.typ, root.valueLength)
	}
	if len(root.value) != 52 {
		t.Fatalf("VS_FIXEDFILEINFO is %d bytes, want 52", len(root.value))
	}
	fi := root.value
	if sig := binary.LittleEndian.Uint32(fi); sig != 0xFEEF04BD {
		t.Errorf("VS_FIXEDFILEINFO signature is %#x", sig)
	}
	if ms := binary.LittleEndian.Uint32(fi[8:]); ms != 1<<16|2 {
		t.Errorf("dwFileVersionMS is %#x, want 1.2", ms)
	}
	if ls := binary.LittleEndian.Uint32(fi[12:]); ls != 3<<16|0 {
		t.Errorf("dwFileVersionLS is %#x, want 3.0", ls)
	}
	if ms, ls := binary.LittleEndian.Uint32(fi[16:]), binary.LittleEndian.Uint32(fi[20:]); ms != 1<<16|2 || ls != 3<<16 {
		t.Errorf("the product version differs from the file version")
	}

	strings, ok := child(root, "StringFileInfo")
	if !ok {
		t.Fatal("no StringFileInfo block")
	}
	table, ok := child(strings, stringKey)
	if !ok {
		t.Fatalf("no %q string table", stringKey)
	}
	for _, want := range [][2]string{
		{"FileDescription", "CScanner Agent"},
		{"FileVersion", "1.2.3"},
		{"InternalName", "cscanner-agent"},
		{"OriginalFilename", "cscanner-agent.exe"},
		{"ProductName", "CScanner"},
		{"ProductVersion", "1.2.3"},
	} {
		block, ok := child(table, want[0])
		if !ok {
			t.Errorf("string table has no %s", want[0])
			continue
		}
		if got := decodeUTF16(block.value); got != want[1] {
			t.Errorf("%s is %q, want %q", want[0], got, want[1])
		}
		if int(block.valueLength)*2 != len(block.value) {
			t.Errorf("%s: wValueLength %d does not count the %d value bytes", want[0], block.valueLength, len(block.value))
		}
	}

	vars, ok := child(root, "VarFileInfo")
	if !ok {
		t.Fatal("no VarFileInfo block")
	}
	translation, ok := child(vars, "Translation")
	if !ok {
		t.Fatal("no Translation block")
	}
	if len(translation.value) != 4 {
		t.Fatalf("Translation is %d bytes, want the language and code page pair", len(translation.value))
	}
	if lang := binary.LittleEndian.Uint16(translation.value); lang != langID {
		t.Errorf("Translation language is %#x, want %#x", lang, langID)
	}
	if cp := binary.LittleEndian.Uint16(translation.value[2:]); cp != codePage {
		t.Errorf("Translation code page is %#x, want %#x", cp, codePage)
	}
}

// node is one parsed VERSIONINFO block.
type block struct {
	key         string
	typ         uint16
	valueLength uint16
	value       []byte
	children    []block
}

func child(n block, key string) (block, bool) {
	for _, c := range n.children {
		if c.key == key {
			return c, true
		}
	}
	return block{}, false
}

// parseNode decodes one block and returns it with the bytes that follow it.
func parseNode(b []byte) (block, []byte, error) {
	if len(b) < 6 {
		return block{}, b, errShortBlock
	}
	length := int(binary.LittleEndian.Uint16(b))
	n := block{
		valueLength: binary.LittleEndian.Uint16(b[2:]),
		typ:         binary.LittleEndian.Uint16(b[4:]),
	}
	if length < 6 || length > len(b) {
		return block{}, b, errBadLength
	}
	if length%4 != 0 {
		return block{}, b, errUnaligned
	}
	body := b[:length]

	key, used, err := readUTF16z(body[6:])
	if err != nil {
		return block{}, b, err
	}
	n.key = key
	off := 6 + used
	off += (4 - off%4) % 4

	size := int(n.valueLength)
	if n.typ == 1 {
		size *= 2 // strings count UTF-16 units, not bytes
	}
	if off+size > len(body) {
		return block{}, b, errBadLength
	}
	n.value = body[off : off+size]
	off += size
	off += (4 - off%4) % 4
	if off > len(body) {
		return block{}, b, errBadLength
	}

	rest := body[off:]
	for len(rest) > 0 {
		inner, next, err := parseNode(rest)
		if err != nil {
			return block{}, b, err
		}
		n.children = append(n.children, inner)
		rest = next
	}
	return n, b[length:], nil
}

func readUTF16z(b []byte) (string, int, error) {
	var units []uint16
	for i := 0; i+1 < len(b); i += 2 {
		u := binary.LittleEndian.Uint16(b[i:])
		if u == 0 {
			return decodeUTF16Raw(units), i + 2, nil
		}
		units = append(units, u)
	}
	return "", 0, errShortBlock
}

func decodeUTF16(b []byte) string {
	var units []uint16
	for i := 0; i+1 < len(b); i += 2 {
		units = append(units, binary.LittleEndian.Uint16(b[i:]))
	}
	for len(units) > 0 && units[len(units)-1] == 0 {
		units = units[:len(units)-1]
	}
	return decodeUTF16Raw(units)
}
