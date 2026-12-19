// Command redact is the eval harness entry point for the desensitization
// logic: it reads text from stdin, runs the guard detector with no
// enterprise word lists, and prints the redacted text that would go
// upstream. evals/run_eval.py shells out to it, so the eval measures the
// real detector/redactor, not a copy.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/myjnathan/agentgate/internal/guard"
)

func main() {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	text := string(raw)
	detector := guard.NewDetector(nil, nil)
	findings := detector.Scan(text)
	redacted := guard.NewRedactor().Redact(text, findings)
	fmt.Print(redacted)
}
