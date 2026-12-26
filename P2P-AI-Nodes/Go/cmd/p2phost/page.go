package main

// page.go -- `p2phost page`: shared pages that several people write (internal/peerhost/pages.go; docs/commands/p2phost.md).
//
// Inputs / trust boundaries: flags of the person; changes, invite codes and Markdown from standard input or a file that the
// person names. Outputs: JSON on stdout; one new file with export; a release with publish.
//
// Security controls: an invite code is a secret, so it is read from standard input and never from an argument (CWE-214); input
// is capped (CWE-400); export never writes over a file (CWE-73); publish goes through the scan for keys and passwords.
//
// Dependencies: Go standard library, internal/peerhost, internal/shareddoc, internal/reach.

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/peerhost"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/shareddoc"
)

const maxPageInput = 16 << 20

var pageVerbs = []string{"new", "list", "show", "edit", "sync", "invite", "join", "remove", "export", "publish", "form", "fill", "leave"}

func readAll(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxPageInput+1))
	if err != nil {
		return nil, errors.New("the input cannot be read")
	}
	if len(b) > maxPageInput {
		return nil, errors.New("the input is longer than 16 MiB")
	}
	return b, nil
}

// page runs one verb. in is standard input: the changes of edit, the code of join.
func page(ctx context.Context, args []string, in io.Reader) error {
	if len(args) == 0 || !slices.Contains(pageVerbs, args[0]) {
		return wrong("page " + strings.Join(pageVerbs, "|"))
	}
	verb := args[0]
	fs := flag.NewFlagSet("p2phost page "+verb, flag.ContinueOnError)
	home := fs.String("home", defaultHome(), "folder with the owner's secret")
	id := fs.String("page", "", "id of the page")
	title := fs.String("title", "", "title (new; default with --file: the title in the file)")
	as := fs.String("as", "", "your own name, as the other members see it (new)")
	name := fs.String("name", "", "name of the new member (invite)")
	role := fs.String("role", peerhost.RoleEditor, "editor or reader (invite)")
	member := fs.String("member", "", "id of a member (remove)")
	file := fs.String("file", "", "Markdown file, or CSV file for a table, to start from, or - for standard input (new)")
	kind := fs.String("kind", shareddoc.KindPage, "page, table or canvas (new)")
	out := fs.String("out", "", "new file to write: .md or .html, .csv for a table, .svg for a canvas; without it the Markdown is printed (export)")
	part := fs.String("part", "", "id of one view of a table or one frame of a canvas; default everything (export, publish)")
	form := fs.String("form", "", "id of a form of the table (form)")
	site := fs.String("site", "", "name of the site that shows the page (publish)")
	days := fs.Int("days", 180, "days until the site's release ends, 1-400 (publish)")
	force := fs.Bool("force", false, "leave also when a provider does not answer")
	relayCA := fs.String("relay-ca", "", "certificate file of a relay with a private CA")
	if err := parse(fs, args[1:], 0); err != nil {
		return err
	}
	if *home == "" {
		return wrong("--home is required")
	}
	h, err := peerhost.OpenHome(*home, false)
	if err != nil {
		return err
	}
	dial := func(relays []string) (*reach.Dialer, error) { return peerhost.RelayDialer(relays, *relayCA, true) }

	switch verb {
	case "list":
		ps, err := h.Pages()
		if err != nil {
			return err
		}
		return show(ps)
	case "new":
		p, err := newDoc(h, *kind, *title, *as, *file, in)
		if err != nil {
			return err
		}
		return view(p)
	case "join":
		b, err := readAll(in)
		if err != nil {
			return err
		}
		p, err := h.Join(ctx, string(b), dial)
		if err != nil {
			return err
		}
		return view(p)
	case "fill":
		return fill(ctx, in, dial)
	case "sync":
		if *id == "" {
			return syncAll(ctx, h, dial)
		}
	}
	if *id == "" {
		return wrong("page " + verb + " needs --page")
	}
	p, err := h.Page(*id)
	if err != nil {
		return err
	}
	switch verb {
	case "show":
		return view(p)
	case "edit":
		b, err := readAll(in)
		if err != nil {
			return err
		}
		var edits []peerhost.Edit
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(&edits); err != nil {
			return wrong("page edit reads a JSON list of changes from standard input")
		}
		if _, err := d.Token(); err != io.EOF {
			return wrong("page edit reads one JSON list")
		}
		ids, err := p.Edit(edits)
		if err != nil {
			return err
		}
		v, err := p.View()
		if err != nil {
			return err
		}
		return show(map[string]any{"ids": ids, "page": v})
	case "sync":
		r, err := p.Sync(ctx, dial)
		if err != nil {
			return err
		}
		return show(r)
	case "invite":
		code, err := p.Invite(*name, *role)
		if err != nil {
			return err
		}
		return show(map[string]string{"code": code, "problem": synced(ctx, p, dial),
			"keep_secret": "who has this code can open the page as this member; send it only to this person"})
	case "remove":
		if err := p.RemoveMember(*member); err != nil {
			return err
		}
		return show(map[string]string{"removed": *member, "problem": synced(ctx, p, dial)})
	case "export":
		return export(p, *out, *part)
	case "publish":
		return publishPage(h, p, *site, *part, *days)
	case "form":
		problem := synced(ctx, p, dial) // makes the inbox of a form that was just opened
		code, err := p.FormCode(*form)
		if err != nil {
			return err
		}
		return show(map[string]string{"code": code, "problem": problem,
			"give_to": "everybody who should fill in the form; the code opens neither the table nor the answers of others"})
	default: // leave
		if err := p.Leave(ctx, dial, *force); err != nil {
			return err
		}
		return show(map[string]string{"left": *id})
	}
}

// newDoc starts a page, table or canvas, from a file when there is one.
func newDoc(h *peerhost.Home, kind, title, as, file string, in io.Reader) (*peerhost.SharedPage, error) {
	if !slices.Contains(shareddoc.DocKinds, kind) || (kind == shareddoc.KindCanvas && file != "") {
		return nil, wrong("page new has --kind page, table or canvas; a canvas starts without --file")
	}
	var text []byte
	if file != "" {
		if file != "-" {
			f, err := os.Open(file) // #nosec G304 -- the person names the file
			if err != nil {
				return nil, errors.New("the file cannot be opened")
			}
			defer f.Close()
			in = f
		}
		var err error
		if text, err = readAll(in); err != nil {
			return nil, err
		}
	}
	var blocks []shareddoc.Block
	var cols []shareddoc.Record
	var rows [][]string
	var err error
	switch {
	case file == "":
	case kind == shareddoc.KindTable:
		cols, rows, err = shareddoc.ParseCSV(text)
	default:
		var t string
		t, blocks, err = shareddoc.ParseMarkdown(string(text))
		title = cmp.Or(title, t)
	}
	if err != nil {
		return nil, err
	}
	if title == "" && file != "" && file != "-" {
		title = strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
	}
	switch kind {
	case shareddoc.KindTable:
		return h.NewTable(title, as, cols, rows)
	case shareddoc.KindCanvas:
		return h.NewCanvas(title, as)
	}
	return h.NewPage(title, as, blocks)
}

// fill shows a form, or sends the answers of the person when there are any.
func fill(ctx context.Context, in io.Reader, dial dialer) error {
	b, err := readAll(in)
	if err != nil {
		return err
	}
	var req struct {
		Code  string            `json:"code"`
		Cells map[string]string `json:"cells"`
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil {
		return wrong(`page fill reads {"code": "...", "cells": {"COLUMN": "answer"}} from standard input; without cells it shows the form`)
	}
	form, err := peerhost.ReadForm(req.Code)
	if err != nil {
		return err
	}
	if req.Cells == nil {
		return show(form)
	}
	n, err := peerhost.FillForm(ctx, req.Code, req.Cells, dial)
	if err != nil {
		return err
	}
	return show(map[string]int{"sent_to": n})
}

type dialer = func([]string) (*reach.Dialer, error)

func view(p *peerhost.SharedPage) error {
	v, err := p.View()
	if err != nil {
		return err
	}
	return show(v)
}

// synced sends a change of the member list. Without a provider that answers, the change is kept and the text says why.
func synced(ctx context.Context, p *peerhost.SharedPage, dial dialer) string {
	if _, err := p.Sync(ctx, dial); err != nil {
		return "this holds after the next sync: " + err.Error()
	}
	return ""
}

func syncAll(ctx context.Context, h *peerhost.Home, dial dialer) error {
	ps, err := h.Pages()
	if err != nil {
		return err
	}
	rows, failed := []map[string]any{}, false
	for _, v := range ps {
		row := map[string]any{"page": v.ID, "title": v.Title}
		p, err := h.Page(v.ID)
		if err == nil {
			var r peerhost.PageSync
			if r, err = p.Sync(ctx, dial); err == nil {
				row["result"] = r
			}
		}
		if err != nil {
			row["error"], failed = err.Error(), true
		}
		rows = append(rows, row)
	}
	if err := show(rows); err != nil {
		return err
	}
	if failed {
		return errors.New("not every page was synced, see above")
	}
	return nil
}

// formats are the endings of files that export writes; which of them a document has depends on its kind.
var formats = []string{"md", "html", "csv", "svg"}

func export(p *peerhost.SharedPage, out, part string) error {
	format := strings.TrimPrefix(strings.ToLower(filepath.Ext(out)), ".")
	if out == "" {
		format = "md"
	} else if !slices.Contains(formats, format) {
		return wrong("page export writes a .md, .html, .csv or .svg file")
	}
	b, err := p.Export(format, part)
	if err != nil {
		return err
	}
	if out == "" {
		return show(map[string]string{"markdown": string(b)})
	}
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the person names the file
	if err != nil {
		return errors.New("the file cannot be made; is it there already?")
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Close()); err != nil {
		return errors.New("the file cannot be written")
	}
	return show(map[string]string{"written": out})
}

// publishPage makes a release of a site that shows the page as it is now. Later changes of the page stay private until the next
// publish.
func publishPage(h *peerhost.Home, p *peerhost.SharedPage, site, part string, days int) error {
	if site == "" {
		return wrong("page publish needs --site")
	}
	if s, err := h.Site(site); err == nil && s.Releases[len(s.Releases)-1].Note != pageNote {
		return errors.New("a site with this name was not made from a page; choose another name")
	}
	b, err := p.Export("html", part)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "p2phost-page-")
	if err != nil {
		return errors.New("a folder for temporary files cannot be made")
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "index.html"), b, 0o600); err != nil {
		return errors.New("a temporary file cannot be written")
	}
	unlock, err := h.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	s, err := h.Publish(site, dir, peerhost.PublishOptions{Days: days, Note: pageNote})
	if err != nil {
		return err
	}
	return showSite(s)
}

const pageNote = "from a shared page"
