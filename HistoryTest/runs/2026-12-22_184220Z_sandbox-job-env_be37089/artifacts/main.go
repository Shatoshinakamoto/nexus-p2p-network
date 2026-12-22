// Starts a program with a chosen argv[0], as the sandbox runner starts its own helper modes, and ends with its exit code.
package main

import (
	"os"
	"os/exec"
)

func main() {
	c := exec.Command(os.Args[1])
	c.Args = os.Args[2:]
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	_ = c.Run()
	os.Exit(c.ProcessState.ExitCode())
}
