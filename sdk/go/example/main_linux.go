// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"fmt"
	agent "github.com/blossom9601-art/sandbox-runtime/sdk/go"
	"os"
	"time"
)

func run() error {
	c, e := agent.New(os.Getenv("AGENT_SOCKET"))
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	task, e := agent.NewJob("shell", "exit 0")
	if e != nil {
		return e
	}
	p, e := c.Plan(ctx, agent.Document{"language": task.Language})
	if e != nil {
		return e
	}
	fmt.Println(task.ID, p["policyDigest"])
	r, e := c.Run(ctx, task)
	if e != nil {
		return e
	}
	fmt.Println(r.Receipt["phase"], r.Receipt["failure"], r.Receipt["cleanup"])
	if r.Receipt["success"] != true {
		return fmt.Errorf("execution not successful")
	}
	return nil
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
