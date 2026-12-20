// Command releasecheck scans a public export tree.
package main

import (
	"fmt"
	"os"

	"pqtrail/internal/release"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: releasecheck DIR")
		os.Exit(2)
	}
	if err := release.ScanTree(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "releasecheck: %s\n", err)
		os.Exit(1)
	}
	fmt.Println("releasecheck: OK")
}
