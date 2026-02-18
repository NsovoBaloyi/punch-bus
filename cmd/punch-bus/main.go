package main

import (
	"github.com/NsovoBaloyi/punch-bus/cmd/punch-bus/cli"
	"github.com/projectdiscovery/gologger"
)

func main() {

	if err := cli.Execute(); err != nil {
		gologger.Fatal().Msgf("Error executing command: %s", err)
	}
}
