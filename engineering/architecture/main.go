// Command architecture checks this repository against its package policy.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/zanelyn/go-foundation/architecture"
)

func main() {
	logger := log.New(os.Stderr, "", 0)
	root := flag.String("root", ".", "repository root")
	list := flag.Bool("list-modules", false, "print the registered module directories, one per line")
	flag.Parse()
	if flag.NArg() != 0 {
		logger.Fatal("unexpected positional arguments")
	}
	policy := projectPolicy()
	var err error
	if *list {
		err = listModules(os.Stdout, policy.Modules)
	} else {
		err = architecture.Check(context.Background(), *root, policy, os.Stdout)
	}
	if err != nil {
		logger.Fatal(err)
	}
}

func listModules(out io.Writer, modules []architecture.Module) error {
	for _, module := range modules {
		if _, err := fmt.Fprintln(out, module.Directory); err != nil {
			return err
		}
	}
	return nil
}
