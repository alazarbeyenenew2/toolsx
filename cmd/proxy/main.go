// Command proxy will run the HTTP interception proxy (Milestone 5).
//
// It is intentionally not implemented yet: the specification requires the
// spidering MVP to be complete and tested before proxy work starts.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "wsw proxy: not implemented yet (planned for Milestone 5; see docs/IMPLEMENTATION_STATUS.md)")
	os.Exit(2)
}
