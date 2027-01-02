// SPDX-License-Identifier: Apache-2.0
// Compile in the standalone SDK module during the owner-only Linux tests.
package main

import (
	"context"
	"errors"
	"fmt"
	agent "github.com/blossom9601-art/sandbox-runtime/sdk/go"
	"os"
)

func require(ok bool) {
	if !ok {
		panic("contract check failed")
	}
}
func main() {
	ctx := context.Background()
	c, e := agent.New(os.Args[1])
	require(e == nil)
	_, e = agent.New("http://example.invalid")
	require(e != nil)
	id := os.Args[2]
	v, e := c.Identity(ctx)
	require(e == nil && v["project"] == "sdk")
	v, e = c.Profiles(ctx)
	require(e == nil && len(v["profiles"].([]any)) == 8)
	py := agent.Job{ID: id, Language: "python", Program: "print(17)"}
	r, e := c.Run(ctx, py)
	require(e == nil && r.Duplicate && r.Receipt["failure"] == "APPLIANCE_PIN_REQUIRED")
	v, e = c.Receipt(ctx, id)
	require(e == nil && v["phase"] == "denied")
	_, e = c.Receipt(ctx, "../../")
	require(e != nil)
	py.Program = "print(29)"
	_, e = c.Run(ctx, py)
	var ae *agent.Error
	require(errors.As(e, &ae) && ae.Code == "REQUEST_CHANGED" && ae.Status == 409)
	s, e := agent.NewJob("shell", "exit 17")
	require(e == nil)
	v, e = c.Plan(ctx, agent.Document{"language": s.Language})
	require(e == nil && v["policy"].(map[string]any)["network"] == "deny")
	r, e = c.Run(ctx, s)
	require(e == nil && !r.Duplicate && r.Receipt["phase"] == "denied")
	v, e = c.Receipts(ctx, 0)
	require(e == nil && len(v["rows"].([]any)) == 3)
	v, e = c.Audit(ctx, 0)
	require(e == nil && len(v["rows"].([]any)) == 6)
	v, e = c.Report(ctx, 0)
	require(e == nil && len(v["pairs"].([]any)) == 3)
	fmt.Println("ok go")
}
