// Command pqtrail-wasm reads one verification request JSON document from stdin
// and writes one result JSON document to stdout. It has no network and no
// directory access. The same main builds for the host GOOS and for js/wasm.
package main

import (
	"io"
	"os"

	"pqtrail/internal/verify"
)

func main() {
	in, err := io.ReadAll(io.LimitReader(os.Stdin, 130<<20))
	if err != nil {
		_, _ = os.Stdout.Write(verify.VerifyJSON(nil))
		return
	}
	_, _ = os.Stdout.Write(annotate(in, verify.VerifyJSON(in)))
}
