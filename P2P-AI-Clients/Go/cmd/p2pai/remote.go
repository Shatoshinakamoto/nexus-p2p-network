// remote.go — `p2pai remote`: pair a phone or browser with this key (SHP-N9; docs/commands/p2pai-remote.md).
//
// Inputs: arguments and the API key read by main.go. Output: the one-time code, device names and ids.
// SECURITY: nothing is paired without the confirm subcommand and the number read off the phone; publishing rights
// are off unless --allow-publish is typed; device names come from the phone and are sanitized (CWE-150).
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"
)

const remoteUsage = "remote: pair, confirm ID NUMBER [--allow-publish], list, revoke ID"

func (c *cli) remote(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef(remoteUsage)
	}
	switch sub, rest := args[0], args[1:]; sub {
	case "pair":
		if len(rest) != 0 {
			return usagef(remoteUsage)
		}
		p, err := c.client.RemotePair(ctx)
		if err != nil {
			return err
		}
		if c.json {
			return c.printJSON(p)
		}
		fmt.Fprintf(c.out, "On the phone open %s%s\nCode: %s (valid until %s)\nThen run: p2pai remote confirm %s NUMBER-ON-THE-PHONE\n",
			strings.TrimRight(c.client.BaseURL(), "/"), sanitize(p.Page), sanitize(p.Code),
			time.Unix(p.ExpiresAt, 0).Format("15:04:05"), sanitize(p.PairingID))
		return nil
	case "confirm":
		fs := flag.NewFlagSet("remote confirm", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		publish := fs.Bool("allow-publish", false, "")
		var pos []string
		for len(rest) > 0 { // the flag may stand before or after the two values
			if err := fs.Parse(rest); err != nil {
				return usagef("remote confirm: %v", err)
			}
			if rest = fs.Args(); len(rest) > 0 {
				pos, rest = append(pos, rest[0]), rest[1:]
			}
		}
		if len(pos) != 2 {
			return usagef(remoteUsage)
		}
		paired, err := c.client.RemoteConfirm(ctx, pos[0], pos[1], *publish)
		if err != nil {
			return err
		}
		if paired {
			fmt.Fprintln(c.out, "paired")
		} else {
			fmt.Fprintln(c.out, "confirmed here; now press \"Pair this device\" on the phone")
		}
		return nil
	case "list":
		if len(rest) != 0 {
			return usagef(remoteUsage)
		}
		devices, err := c.client.RemoteList(ctx, false)
		if err != nil {
			return err
		}
		pending, err := c.client.RemoteList(ctx, true)
		if err != nil {
			return err
		}
		if c.json {
			return c.printJSON(map[string]any{"devices": devices, "pairings": pending})
		}
		for _, d := range devices {
			scope := "files-only"
			if d.AllowPublish {
				scope = "allow-publish"
			}
			fmt.Fprintf(c.out, "%s\tpaired\t%s\t%s\n", sanitize(d.ID), scope, sanitize(d.DeviceName))
		}
		for _, d := range pending {
			fmt.Fprintf(c.out, "%s\t%s\t-\t%s\n", sanitize(d.ID), sanitize(d.State), sanitize(d.DeviceName))
		}
		return nil
	case "revoke":
		if len(rest) != 1 {
			return usagef(remoteUsage)
		}
		if err := c.client.RemoteRevoke(ctx, rest[0]); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "revoked")
		return nil
	default:
		return usagef("remote: unknown subcommand %q", sanitize(sub))
	}
}
