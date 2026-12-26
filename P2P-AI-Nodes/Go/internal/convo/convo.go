// Package convo reads the conversation of a person with an agent from the files that agent programs write, and makes the
// text fit to be shown on another screen (SHP-N13 read-only sharing, SHP-N10 chats of another machine).
//
//	convo.go    this file: the messages, and the readers of the known file forms
//	clean.go    what is taken out before anybody else sees a text
//
// Known forms: a JSON object with "messages" or a JSON list (role and content, as chat APIs use them), and JSON Lines with
// one such message in each line, also inside the envelopes that coding agents use ({"type":"user","message":{...}} and
// {"type":"response_item","payload":{...}}).
//
// Inputs / trust boundaries: the file is this person's own, but what is in it came from models, web pages and tools, so it
// is untrusted. Outputs: messages with a role from a fixed list and plain text.
//
// Security controls: CWE-200 (an allow-list decides what is read: text of the person and of the agent; what a tool
// answered, system instructions, hidden thoughts and pictures are left out and only counted), CWE-770 (file, message and
// count limits), CWE-20, NIST AC-4, SI-10.
//
// Dependencies: Go standard library; internal/teleport for the rules of the secret scan.
package convo

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"time"
)

// Limits of one conversation.
const (
	MaxFile     = 64 << 20
	MaxMessages = 5000
	MaxText     = 64 << 10 // bytes of one message; a longer one is cut
	MaxTotal    = 4 << 20  // bytes of all texts
)

// The roles of a message.
const (
	Person = "person"
	Agent  = "agent"
	Tool   = "tool" // the name of a tool that the agent used, nothing more
)

// Message is one entry of a conversation.
type Message struct {
	Role string `json:"role"`
	Text string `json:"text"`
}

// LeftOut counts what a file had and Parse did not take.
type LeftOut struct {
	ToolResults int `json:"tool_results,omitempty"`
	System      int `json:"system,omitempty"`
	Hidden      int `json:"hidden,omitempty"` // thoughts and side conversations
	Media       int `json:"media,omitempty"`
	Unknown     int `json:"unknown,omitempty"`
}

// ErrForm is the answer to a file that holds no conversation this package knows.
var ErrForm = errors.New("this is no conversation file that p2pnode can read (JSON with \"messages\", or JSON Lines of an agent)")

var toolName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)

// line is every envelope this package looks into; fields that are not named here are never looked at.
type line struct {
	Type      string          `json:"type"`
	Role      string          `json:"role"`
	Content   json.RawMessage `json:"content"`
	ToolCalls []struct {
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
	} `json:"tool_calls"`
	Name      string          `json:"name"`
	Title     string          `json:"title"`
	Message   json.RawMessage `json:"message"`
	Payload   json.RawMessage `json:"payload"`
	Messages  json.RawMessage `json:"messages"`
	Sidechain bool            `json:"isSidechain"`
	Meta      bool            `json:"isMeta"`
}

type reader struct {
	msgs []Message
	left LeftOut
	size int
	full bool
}

func (r *reader) add(role, text string) {
	if text == "" || r.full {
		return
	}
	if len(text) > MaxText {
		text = cut(text, MaxText) + "\n[cut: the message is longer]"
	}
	if len(r.msgs) >= MaxMessages || r.size+len(text) > MaxTotal {
		r.full = true
		return
	}
	r.size += len(text)
	r.msgs = append(r.msgs, Message{role, text})
}

func (r *reader) tool(name string) {
	if !toolName.MatchString(name) {
		name = "(no name)"
	}
	r.add(Tool, name)
}

// one reads one object. depth stops envelopes in envelopes.
func (r *reader) one(raw json.RawMessage, depth int) {
	var l line
	if json.Unmarshal(raw, &l) != nil {
		r.left.Unknown++
		return
	}
	switch {
	case l.Sidechain || l.Meta || l.Type == "reasoning" || l.Type == "thinking":
		r.left.Hidden++
	case depth == 0 && len(l.Message) > 0 && (l.Type == "user" || l.Type == "assistant" || l.Type == "message"):
		r.one(l.Message, 1)
	case depth == 0 && len(l.Payload) > 0 && l.Type == "response_item":
		r.one(l.Payload, 1)
	case l.Type == "function_call" || l.Type == "custom_tool_call":
		r.tool(l.Name)
	case l.Type == "function_call_output" || l.Type == "custom_tool_call_output" || l.Role == "tool" || l.Role == "function":
		r.left.ToolResults++
	case l.Role == "system" || l.Role == "developer":
		r.left.System++
	case l.Role == "user":
		r.content(Person, l.Content)
	case l.Role == "assistant":
		r.content(Agent, l.Content)
		for _, c := range l.ToolCalls {
			r.tool(c.Function.Name)
		}
	default:
		r.left.Unknown++
	}
}

// content reads the text of a message: a string, or a list of parts.
func (r *reader) content(role string, raw json.RawMessage) {
	var s string
	if len(raw) == 0 || json.Unmarshal(raw, &s) == nil {
		r.add(role, s)
		return
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
		Name string `json:"name"`
	}
	if json.Unmarshal(raw, &parts) != nil {
		r.left.Unknown++
		return
	}
	for _, p := range parts {
		switch p.Type {
		case "text", "input_text", "output_text":
			r.add(role, p.Text)
		case "tool_use", "server_tool_use":
			r.tool(p.Name)
		case "tool_result", "web_search_tool_result":
			r.left.ToolResults++
		case "thinking", "redacted_thinking", "reasoning":
			r.left.Hidden++
		case "image", "image_url", "input_image", "document", "input_audio":
			r.left.Media++
		default:
			r.left.Unknown++
		}
	}
}

// Parse reads the content of a conversation file. title is the file's own name for the conversation, or "". The texts are
// as they stand in the file: Cleaner.Clean comes before anybody else sees them.
func Parse(b []byte) (title string, msgs []Message, left LeftOut, err error) {
	if len(b) > MaxFile {
		return "", nil, left, errors.New("the conversation file is larger than 64 MiB")
	}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	r := &reader{}
	var whole line
	var list []json.RawMessage
	if json.Unmarshal(b, &whole) == nil && len(whole.Messages) > 0 {
		if title = whole.Title; title == "" {
			title = whole.Name
		}
		if json.Unmarshal(whole.Messages, &list) != nil {
			return "", nil, left, ErrForm
		}
	} else if json.Unmarshal(b, &list) != nil {
		list = nil
		lines := bytes.Split(b, []byte("\n"))
		for i, l := range lines {
			if l = bytes.TrimSpace(l); len(l) == 0 {
				continue
			}
			if !json.Valid(l) {
				if i == len(lines)-1 && len(list) > 0 {
					break // the program is writing this line right now
				}
				return "", nil, left, ErrForm
			}
			list = append(list, l)
		}
	}
	for _, m := range list {
		r.one(m, 0)
	}
	if r.full {
		return "", nil, left, errors.New("the conversation is too long: at most 5,000 messages and 4 MiB of text")
	}
	if len(r.msgs) == 0 {
		return "", nil, left, ErrForm
	}
	return title, r.msgs, r.left, nil
}

// ReadOpen reads a regular file that is open already, at most MaxFile bytes.
func ReadOpen(f *os.File) ([]byte, time.Time, error) {
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, time.Time{}, errors.New("the conversation is not a plain file")
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if err != nil {
		return nil, time.Time{}, errors.New("the conversation file cannot be read")
	}
	if len(b) > MaxFile {
		return nil, time.Time{}, errors.New("the conversation file is larger than 64 MiB")
	}
	return b, st.ModTime(), nil
}
