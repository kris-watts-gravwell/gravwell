/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package icon

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxStrictSize is the largest icon CheckStrict accepts, in bytes.
const MaxStrictSize = 4 * 1024

const svgNamespace = `http://www.w3.org/2000/svg`

// xmlDecl is the one processing instruction an icon may have, which export tools write at
// the top of a file.  It holds no angle bracket of its own, so an HTML parser that reads it
// as a comment sees it end in the same place an XML parser does.
var xmlDecl = regexp.MustCompile(`^<\?xml\s[^<>]*\?>`)

// CheckStrict reports why an icon is not one a plugin package may carry, or nil.
//
// It applies the same allow lists as Sanitize and refuses where Sanitize drops: an icon
// that passes is one Sanitize keeps whole.  That is a rule for artwork somebody is about
// to publish, who can fix the file when told what is wrong with it.
//
// It also refuses markup that XML and HTML parsers read differently, comments and CDATA
// above all.  An icon is parsed as XML here and as HTML by a page that inlines it, and
// what is a comment to one must not be an element to the other.  This is a second line:
// whoever serves an icon still rebuilds it with Sanitize, and whoever draws one should not
// inline it as it arrived.
func CheckStrict(raw []byte) error {
	switch {
	case len(bytes.TrimSpace(raw)) == 0:
		return errors.New("it is empty")
	case len(raw) > MaxStrictSize:
		return fmt.Errorf("it is %d bytes, the limit is %d", len(raw), MaxStrictSize)
	case !utf8.Valid(raw):
		return errors.New("it is not UTF-8 text")
	}
	body := bytes.TrimSpace(raw)
	body = body[len(xmlDecl.Find(body)):]
	if bytes.Contains(body, []byte(`<!`)) {
		return errors.New("comments, CDATA and document type declarations are not allowed")
	} else if bytes.Contains(body, []byte(`<?`)) {
		return errors.New("processing instructions are not allowed")
	}

	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	var open []string
	var done bool
	var shapes int
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		} else if err != nil {
			return fmt.Errorf("it is not well formed: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := t.Name.Local
			root := len(open) == 0
			switch {
			case root && done:
				return errors.New("there is more than one top level element")
			case root && name != `svg`:
				return fmt.Errorf("the top level element is <%s>, not <svg>", name)
			case t.Name.Space != svgNamespace:
				return fmt.Errorf("<%s> is not in the SVG namespace, <svg> needs xmlns=%q and no prefixes", name, svgNamespace)
			case !iconElements[strings.ToLower(name)] || name != canonical(strings.ToLower(name)):
				return fmt.Errorf("<%s> is not allowed", name)
			case !root && name == `svg`:
				return errors.New("an <svg> inside another is not allowed")
			case !root && isText(open[len(open)-1]):
				return fmt.Errorf("<%s> is not allowed inside <%s>", name, open[len(open)-1])
			}
			if err = strictAttrs(name, t.Attr, root); err != nil {
				return err
			}
			switch name {
			case `path`, `circle`, `ellipse`, `line`, `polyline`, `polygon`, `rect`:
				shapes++
			}
			open = append(open, name)
		case xml.EndElement:
			open = open[:len(open)-1]
			done = len(open) == 0
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 && (len(open) == 0 || !isText(open[len(open)-1])) {
				return errors.New("text is only allowed in <title> and <desc>")
			}
		}
	}
	if shapes == 0 {
		return errors.New("it draws nothing")
	}
	if _, ok := Sanitize(string(raw)); !ok {
		return errors.New("it is not an icon that can be drawn")
	}
	return nil
}

func isText(name string) bool { return name == `title` || name == `desc` }

// strictAttrs holds one element's attributes to the allow list.
func strictAttrs(element string, attrs []xml.Attr, root bool) error {
	var viewBox bool
	for _, a := range attrs {
		name := a.Name.Local
		if a.Name.Space == `` && name == `xmlns` {
			continue // the decoder resolved it, and the element's namespace was checked
		}
		if a.Name.Space != `` {
			return fmt.Errorf("attribute %s:%s of <%s> is not allowed, nor is any with a prefix", a.Name.Space, name, element)
		}
		lower := strings.ToLower(name)
		if !iconAttrs[lower] || name != canonical(lower) || (rootOnlyAttrs[lower] && !root) {
			return fmt.Errorf("attribute %s of <%s> is not allowed", name, element)
		}
		switch {
		case lower == `id`:
			if !idPattern.MatchString(a.Value) {
				return fmt.Errorf("id %q of <%s> is not a plain name", a.Value, element)
			}
			continue
		case lower == `viewbox`:
			if err := checkViewBox(a.Value); err != nil {
				return err
			}
			viewBox = true
		case paintAttrs[lower] && localRef.MatchString(strings.TrimSpace(a.Value)):
			continue // a gradient in this same icon
		}
		// what is left is numbers, names, colours and path data.  None of it has a use
		// for these, and every URL, data: ones included, has a colon.
		if strings.ContainsAny(a.Value, `:\<>"`) || strings.Contains(strings.ToLower(a.Value), `url(`) {
			return fmt.Errorf("attribute %s of <%s> refers to something outside the icon, or is not a plain value", name, element)
		}
	}
	if root && !viewBox {
		return errors.New("<svg> has no viewBox")
	}
	return nil
}

func checkViewBox(v string) error {
	parts := strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' })
	ok := len(parts) == 4
	for i, p := range parts {
		f, err := strconv.ParseFloat(p, 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) || (i > 1 && f <= 0) {
			ok = false
		}
	}
	if !ok {
		return fmt.Errorf("viewBox %q is not four numbers with a width and height above zero", v)
	}
	return nil
}
