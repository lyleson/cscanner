// Command gen-versioninfo writes the Windows VERSIONINFO object that gives a
// release binary its file version, as a .syso file next to the package's
// sources. The go command links a .syso in a package directory into that
// package's Windows builds and ignores it elsewhere, and the file name's
// _windows_AMD64 suffix keeps non-Windows builds from picking it up.
//
// The packaging scripts run this with the same version they pass to
// -ldflags "-X cscanner/internal/buildinfo.Version", so the file version
// Windows reports and the version the agent reports agree, and the MSI's File
// table has a version instead of a blank. It is not part of the product: the
// generated file is a build artifact and is not tracked.
//
//	go run ./scripts/gen-versioninfo -version 1.2.0 -name cscanner-agent \
//	    -description "CScanner Agent" -o cmd/cscanner-agent/versioninfo_windows_amd64.syso
package main

import (
	"flag"
	"fmt"
	"os"

	"cscanner/internal/versioninfo"
)

func main() {
	version := flag.String("version", "", "version to stamp, for example 1.2.0")
	name := flag.String("name", "", "executable base name without .exe, for example cscanner-agent")
	description := flag.String("description", "", "file description; defaults to the executable name")
	product := flag.String("product", "CScanner", "product name")
	arch := flag.String("arch", "amd64", "target architecture: amd64, arm64 or 386")
	out := flag.String("o", "", "path of the .syso file to write")
	flag.Parse()

	if *version == "" || *name == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "gen-versioninfo: -version, -name and -o are required")
		flag.Usage()
		os.Exit(2)
	}
	if *description == "" {
		*description = *name
	}

	err := versioninfo.WriteFile(*out, *version, versioninfo.Info{
		Product:     *product,
		Description: *description,
		Name:        *name,
		Arch:        *arch,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "gen-versioninfo: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("gen-versioninfo: %s carries file version %s\n", *out, *version)
}
