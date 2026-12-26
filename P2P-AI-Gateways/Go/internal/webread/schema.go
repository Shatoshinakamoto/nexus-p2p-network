package webread

// schema.go -- DSV-23: what a person wants to read from a page, and the check that every value has a source on it.
//
// How it works: the person gives a small JSON Schema: one object, or a list of objects, of simple fields. The model gets a
// schema made from it here, in which every field is {"value", "quote"}. A field whose quote is not on the page comes back
// empty with the reason, whatever the model says.
//
// Security: the person's schema is read into the few parts this file knows, and the model's schema is made new from those
// parts (CWE-20). The answer of the model is UNTRUSTED: other names, other types and other lengths are dropped.

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Limits of a schema and an answer (CWE-770).
const (
	maxFields = 40
	maxRows   = 200
	maxValue  = 4000
	maxQuote  = 1000
)

var fieldNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)

// Field is one thing to find.
type Field struct {
	Name, Type, Item, Desc string // Type: string, number, integer, boolean or array; Item: the type inside an array
	Enum                   []string
	Required               bool
}

// Schema is a checked request.
type Schema struct {
	List   bool // many objects of the same kind
	Fields []Field
}

type rawSchema struct {
	Type        string                     `json:"type"`
	Title       string                     `json:"title"`
	Description string                     `json:"description"`
	Properties  map[string]json.RawMessage `json:"properties"`
	Required    []string                   `json:"required"`
	Items       json.RawMessage            `json:"items"`
	Enum        []string                   `json:"enum"`
	Additional  any                        `json:"additionalProperties"`
	Dialect     string                     `json:"$schema"`
}

var errSchema = errors.New("schema must be an object with properties, or an array of such objects")

func readSchema(b []byte) (r rawSchema, err error) {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields() // a rule we would not follow must not be accepted silently
	if err = dec.Decode(&r); err != nil {
		return r, errors.New("schema has a part that is not supported; use type, properties, required, items, enum and description")
	}
	return r, nil
}

// ParseSchema checks a person's schema.
func ParseSchema(b []byte) (*Schema, error) {
	r, err := readSchema(b)
	if err != nil {
		return nil, err
	}
	s := &Schema{}
	if r.Type == "array" {
		s.List = true
		if r, err = readSchema(r.Items); err != nil {
			return nil, err
		}
	}
	if r.Type != "object" || len(r.Properties) == 0 {
		return nil, errSchema
	}
	if len(r.Properties) > maxFields {
		return nil, fmt.Errorf("schema has more than %d properties", maxFields)
	}
	simple := []string{"string", "number", "integer", "boolean"}
	for name, raw := range r.Properties {
		p, err := readSchema(raw)
		if err != nil {
			return nil, err
		}
		f := Field{Name: name, Type: p.Type, Desc: p.Description, Enum: p.Enum, Required: slices.Contains(r.Required, name)}
		if p.Type == "array" {
			it, err := readSchema(p.Items)
			if err != nil {
				return nil, err
			}
			f.Item, f.Enum = it.Type, it.Enum
		}
		switch {
		case !fieldNameRe.MatchString(name):
			return nil, errors.New("a property name must be 1-64 letters, digits, _ or -")
		case !slices.Contains(simple, f.Type) && !(f.Type == "array" && slices.Contains(simple, f.Item)):
			return nil, fmt.Errorf("property %s must be a string, number, integer, boolean or a list of one of them", name)
		case len(f.Desc) > 500 || len(f.Enum) > 50:
			return nil, fmt.Errorf("property %s has a description over 500 bytes or more than 50 enum values", name)
		}
		s.Fields = append(s.Fields, f)
	}
	slices.SortFunc(s.Fields, func(a, b Field) int { return strings.Compare(a.Name, b.Name) })
	return s, nil
}

// ForModel is the JSON Schema of the model's answer.
func (s *Schema) ForModel() map[string]any {
	props, req := map[string]any{}, []any{}
	for _, f := range s.Fields {
		one := func(t string) map[string]any {
			m := map[string]any{"type": t}
			if len(f.Enum) > 0 && t == "string" {
				e := make([]any, len(f.Enum))
				for i, x := range f.Enum {
					e[i] = x
				}
				m["enum"] = e
			}
			return m
		}
		val := one(f.Type)
		if f.Type == "array" {
			val = map[string]any{"type": "array", "items": one(f.Item)}
		}
		props[f.Name] = map[string]any{"type": "object", "required": []any{"value", "quote"}, "properties": map[string]any{
			"value": map[string]any{"anyOf": []any{val, map[string]any{"type": "null"}}}, "quote": map[string]any{"type": "string"}}}
		req = append(req, f.Name)
	}
	obj := map[string]any{"type": "object", "properties": props, "required": req}
	if s.List {
		return map[string]any{"type": "object", "required": []any{"items"}, "properties": map[string]any{"items": map[string]any{"type": "array", "items": obj}}}
	}
	return obj
}

// Describe lists the fields in words for the model.
func (s *Schema) Describe() string {
	var b strings.Builder
	for _, f := range s.Fields {
		fmt.Fprintf(&b, "- %s (%s", f.Name, f.Type)
		if f.Item != "" {
			fmt.Fprintf(&b, " of %s", f.Item)
		}
		b.WriteString(")")
		if f.Desc != "" {
			b.WriteString(": " + strings.Join(strings.Fields(f.Desc), " "))
		}
		b.WriteString("\n")
	}
	return b.String()
}

// Found is one field of the answer.
type Found struct {
	Value  any    `json:"value"`            // null when nothing on the page supports it
	Source string `json:"source"`           // the words on the page
	Exact  bool   `json:"exact"`            // the value itself is in those words; false: the model derived it from them
	Reason string `json:"reason,omitempty"` // not_found, quote_not_on_page or wrong_type
}

// Check reads a model's answer and keeps only fields whose quote is on the page. missing counts the required fields that
// stayed empty.
func (s *Schema) Check(answer []byte, page Page) (rows []map[string]Found, missing int, err error) {
	type cell struct {
		Value any    `json:"value"`
		Quote string `json:"quote"`
	}
	var list []map[string]json.RawMessage
	if s.List {
		var o struct {
			Items []map[string]json.RawMessage `json:"items"`
		}
		err = json.Unmarshal(answer, &o)
		list = o.Items
	} else {
		var o map[string]json.RawMessage
		err = json.Unmarshal(answer, &o)
		list = append(list, o)
	}
	if err != nil {
		return nil, 0, errors.New("the model's answer is not the asked JSON")
	}
	for _, o := range list[:min(len(list), maxRows)] {
		row, any := map[string]Found{}, false
		for _, f := range s.Fields {
			var c cell
			out := Found{Reason: "not_found"}
			if json.Unmarshal(o[f.Name], &c) == nil && c.Value != nil && c.Value != "" {
				v, okType := f.fit(c.Value)
				switch {
				case !okType:
					out.Reason = "wrong_type"
				case len(c.Quote) > maxQuote || !page.Has(c.Quote, 1):
					out.Reason = "quote_not_on_page"
				default:
					out = Found{Value: v, Source: strings.TrimSpace(c.Quote), Exact: supports(c.Quote, v)}
					any = true
				}
			}
			if out.Value == nil && f.Required {
				missing++
			}
			row[f.Name] = out
		}
		if any || !s.List {
			rows = append(rows, row)
		}
	}
	return rows, missing, nil
}

// fit brings v to the field's type.
func (f Field) fit(v any) (any, bool) {
	one := func(t string, v any) (any, bool) {
		switch t {
		case "string":
			s, ok := v.(string)
			return s, ok && len(s) <= maxValue && (len(f.Enum) == 0 || slices.Contains(f.Enum, s))
		case "boolean":
			b, ok := v.(bool)
			return b, ok
		}
		n, ok := v.(float64)
		return v, ok && !math.IsInf(n, 0) && !math.IsNaN(n) && (t != "integer" || n == math.Trunc(n))
	}
	if f.Type != "array" {
		return one(f.Type, v)
	}
	l, ok := v.([]any)
	if !ok || len(l) == 0 || len(l) > 100 {
		return nil, false
	}
	for _, x := range l {
		if _, ok := one(f.Item, x); !ok {
			return nil, false
		}
	}
	return l, true
}

// supports says whether the value itself is in the quoted words.
func supports(quote string, v any) bool {
	switch x := v.(type) {
	case string:
		return NewPage(quote).Has(x, 1)
	case float64:
		// "1,299.00" and "1 299" are the number 1299.
		plain := strings.NewReplacer(",", "", " ", "", "\u00a0", "", "'", "").Replace(quote)
		for _, t := range strings.FieldsFunc(plain, func(r rune) bool { return r != '.' && r != '-' && (r < '0' || r > '9') }) {
			if n, err := strconv.ParseFloat(strings.TrimRight(t, ".-"), 64); err == nil && n == x {
				return true
			}
		}
		return false
	case []any:
		return !slices.ContainsFunc(x, func(e any) bool { return !supports(quote, e) })
	}
	return false // yes and no are always a reading of the words
}
