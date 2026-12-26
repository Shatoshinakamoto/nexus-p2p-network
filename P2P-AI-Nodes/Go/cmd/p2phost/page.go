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

var pageVerbs = []string{"new", "list", "show", "edit", "sync", "invite", "join", "remove", "export", "publish", "leave"}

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
	file := fs.String("file", "", "Markdown file to start from, or - for standard input (new)")
	out := fs.String("out", "", "new file to write, .md or .html; without it the Markdown is printed (export)")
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
		var blocks []shareddoc.Block
		if *file != "" {
			from := in
			if *file != "-" {
				f, err := os.Open(*file)
				if err != nil {
					return errors.New("the file cannot be opened")
				}
				defer f.Close()
				from = f
			}
			b, err := readAll(from)
			if err != nil {
				return err
			}
			t, bs, err := shareddoc.ParseMarkdown(string(b))
			if err != nil {
				return err
			}
			blocks = bs
			if *title == "" {
				*title = t
			}
			if *title == "" && *file != "-" {
				*title = strings.TrimSuffix(filepath.Base(*file), filepath.Ext(*file))
			}
		}
		p, err := h.NewPage(*title, *as, blocks)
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
		return export(p, *out)
	case "publish":
		return publishPage(h, p, *site, *days)
	default: // leave
		if err := p.Leave(ctx, dial, *force); err != nil {
			return err
		}
		return show(map[string]string{"left": *id})
	}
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

// pageBytes is the page as a file of the kind that name ends with.
func pageBytes(p *peerhost.SharedPage, name string) ([]byte, error) {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".md":
		s, err := p.Markdown()
		return []byte(s), err
	case ".html":
		return p.HTML()
	}
	return nil, wrong("page export writes a .md or a .html file")
}

func export(p *peerhost.SharedPage, out string) error {
	if out == "" {
		s, err := p.Markdown()
		if err != nil {
			return err
		}
		return show(map[string]string{"markdown": s})
	}
	b, err := pageBytes(p, out)
	if err != nil {
		return err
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
func publishPage(h *peerhost.Home, p *peerhost.SharedPage, site string, days int) error {
	if site == "" {
		return wrong("page publish needs --site")
	}
	if s, err := h.Site(site); err == nil && s.Releases[len(s.Releases)-1].Note != pageNote {
		return errors.New("a site with this name was not made from a page; choose another name")
	}
	b, err := p.HTML()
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
