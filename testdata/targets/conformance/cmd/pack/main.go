// Command pack writes <out>/<lang>-<variant>/{source.zip,openapi.yaml} for
// every validation target listed in the manifest.
package main

import (
	"flag"
	"fmt"
	"log"
	"path/filepath"

	"wktarget/conformance"
	"wktarget/conformance/pack"
)

func main() {
	root := flag.String("root", "..", "the testdata/targets directory holding manifest.yaml")
	out := flag.String("out", "", "output directory (default <root>/dist)")
	flag.Parse()
	if *out == "" {
		*out = filepath.Join(*root, "dist")
	}
	m, err := conformance.LoadManifest(filepath.Join(*root, "manifest.yaml"))
	if err != nil {
		log.Fatal(err)
	}
	if err := pack.All(m, *out); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("packed %d targets into %s\n", len(m.Targets), *out)
}
