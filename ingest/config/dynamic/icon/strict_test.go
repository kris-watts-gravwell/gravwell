/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package icon

import (
	"strings"
	"testing"
)

// in puts a body in an otherwise good icon.
func in(body string) string {
	return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">` + body + `</svg>`
}

const dot = `<circle cx="12" cy="12" r="4"/>`

// TestCheckStrictAccepts is what a drawing may be made of.
func TestCheckStrictAccepts(t *testing.T) {
	for name, raw := range map[string]string{
		`a shape`:                    in(dot),
		`every shape`:                in(`<path d="M0 0h4"/><circle r="1"/><ellipse rx="1" ry="2"/><line x1="1" x2="2"/><polyline points="0,0 1,1"/><polygon points="0,0 1,1 0,1"/><rect width="2" height="2"/>`),
		`groups, a title and a desc`: in(`<title>A &amp; B &lt;script&gt;</title><desc>a dot</desc><g fill="#fff" stroke="currentColor" transform="translate(1 2) rotate(45)"><g>` + dot + `</g></g>`),
		`a gradient`: in(`<defs><linearGradient id="a" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#fff"/></linearGradient>` +
			`<radialGradient id="b_1"/></defs><path d="M0 0" fill="url(#a)" stroke="url( '#b_1' )"/>`),
		`an XML declaration`:       `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + in(dot) + "\n",
		`a size of its own`:        `<svg xmlns="http://www.w3.org/2000/svg" width="24px" height="24" viewBox="0,0,24.5 24">` + dot + `</svg>`,
		`as large as it may be`:    in(dot + strings.Repeat(` `, MaxStrictSize-len(in(dot)))),
		`the namespace said again`: in(`<g xmlns="http://www.w3.org/2000/svg">` + dot + `</g>`),
	} {
		if err := CheckStrict([]byte(raw)); err != nil {
			t.Errorf("%s: %v", name, err)
		} else if _, ok := Sanitize(raw); !ok {
			t.Errorf("%s: passed, and Sanitize drops it", name)
		}
	}
}

// TestCheckStrictRefuses is what a drawing may not carry: anything that runs, anything
// that reaches outside the icon, and anything two parsers would read differently.
func TestCheckStrictRefuses(t *testing.T) {
	const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"`
	for name, raw := range map[string]string{
		`nothing`:                      ``,
		`white space`:                  " \n ",
		`too much`:                     in(dot + strings.Repeat(` `, MaxStrictSize)),
		`not UTF-8`:                    in(dot + "<title>\xff</title>"),
		`not markup`:                   `a circle, please`,
		`a PNG`:                        "\x89PNG\r\n\x1a\n",
		`not closed`:                   svg + `>` + dot,
		`not an svg`:                   `<html xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/></html>`,
		`two of them`:                  in(dot) + in(dot),
		`text after it`:                in(dot) + `hello`,
		`no namespace`:                 `<svg viewBox="0 0 24 24">` + dot + `</svg>`,
		`another namespace`:            `<svg xmlns="http://www.w3.org/1999/xhtml" viewBox="0 0 24 24">` + dot + `</svg>`,
		`a prefix`:                     `<s:svg xmlns:s="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><s:path d="M0 0"/></s:svg>`,
		`an undeclared prefix`:         in(dot + `<x:path d="M0 0"/>`),
		`an element of another kind`:   in(dot + `<g xmlns="http://www.w3.org/1999/xhtml">` + dot + `</g>`),
		`no viewBox`:                   `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24">` + dot + `</svg>`,
		`a viewBox of three`:           `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24">` + dot + `</svg>`,
		`a viewBox with no area`:       `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 0 24">` + dot + `</svg>`,
		`a viewBox that is not finite`: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 NaN Inf">` + dot + `</svg>`,
		`nothing drawn`:                in(`<g><title>empty</title></g>`),
		`an svg in an svg`:             in(svg + `>` + dot + `</svg>`),
		`a script`:                     in(dot + `<script>alert(1)</script>`),
		`a script in capitals`:         in(dot + `<SCRIPT>alert(1)</SCRIPT>`),
		`a script that is linked`:      in(dot + `<script href="https://evil.example/x.js"/>`),
		`an event handler`:             in(`<path d="M0 0" onclick="alert(1)"/>`),
		`an event handler on the root`: svg + ` onload="alert(1)">` + dot + `</svg>`,
		`a style sheet`:                in(dot + `<style>@import url(https://evil.example/x.css);</style>`),
		`a style attribute`:            in(`<path d="M0 0" style="fill:url(https://evil.example/x)"/>`),
		`a class`:                      in(`<path d="M0 0" class="danger"/>`),
		`foreign content`:              in(dot + `<foreignObject><body xmlns="http://www.w3.org/1999/xhtml">x</body></foreignObject>`),
		`an embedded picture`:          in(dot + `<image href="data:image/png;base64,iVBORw0KGgo="/>`),
		`a linked picture`:             in(dot + `<image xmlns:xlink="http://www.w3.org/1999/xlink" xlink:href="https://evil.example/x.png"/>`),
		`a use of another file`:        in(dot + `<use href="https://evil.example/x.svg#a"/>`),
		`a link`:                       in(`<a href="https://evil.example/">` + dot + `</a>`),
		`an animation`:                 in(dot + `<animate attributeName="href" to="javascript:alert(1)"/>`),
		`a filter`:                     in(dot + `<filter id="f"/>`),
		`a prefixed attribute`:         in(`<path xmlns:xlink="http://www.w3.org/1999/xlink" xlink:href="#a" d="M0 0"/>`),
		`a paint from elsewhere`:       in(`<path d="M0 0" fill="url(https://evil.example/x.svg#a)"/>`),
		`a paint from beside the page`: in(`<path d="M0 0" fill="url(/api/logout#a)"/>`),
		`a paint in capitals`:          in(`<path d="M0 0" fill="URL(x.svg#a)"/>`),
		`a paint with an escape`:       in(`<path d="M0 0" fill="u\72l(x.svg#a)"/>`),
		`a paint made of data`:         in(`<path d="M0 0" fill="data:image/png;base64,AAAA"/>`),
		`a url where none belongs`:     in(`<path d="M0 0" transform="url(#a)"/>`),
		`markup in a value`:            in(`<path d="M0 0" fill="&lt;script&gt;"/>`),
		`an id that is not a name`:     in(`<g id="a b">` + dot + `</g>`),
		`text among the shapes`:        in(dot + `hello`),
		`a shape in a title`:           in(`<title>` + dot + `</title>` + dot),
		`a comment`:                    in(dot + `<!-- drawn by hand -->`),
		`a comment HTML ends early`:    in(dot + `<!--> <img src=x onerror=alert(1)> -->`),
		`a comment before it`:          `<!-- hi -->` + in(dot),
		`CDATA`:                        in(dot + `<title><![CDATA[<img src=x onerror=alert(1)>]]></title>`),
		`a document type`:              `<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">` + in(dot),
		`an entity of its own`:         `<!DOCTYPE svg [<!ENTITY x SYSTEM "file:///etc/passwd">]>` + in(dot+`<title>&x;</title>`),
		`an entity that is not XML's`:  in(dot + `<title>&nbsp;</title>`),
		`a processing instruction`:     `<?xml-stylesheet href="https://evil.example/x.css"?>` + in(dot),
		`an instruction inside it`:     in(dot + `<?php echo 1 ?>`),
		`markup in the declaration`:    `<?xml version="1.0" ><img src=x onerror=alert(1)> ?>` + in(dot),
		`another encoding`:             `<?xml version="1.0" encoding="UTF-7"?>` + in(dot),
		`the wrong case`:               in(`<Path d="M0 0"/>` + dot),
	} {
		if err := CheckStrict([]byte(raw)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
