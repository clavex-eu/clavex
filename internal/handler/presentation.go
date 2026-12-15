package handler

import (
	"fmt"
	"html/template"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// Interpret only simple field actions inside text and selected attribute
// values. Never hand a publisher the Go evaluator or the authentication model.
type presentation map[string]string

var fieldAction = regexp.MustCompile(`^\{\{\s*\.([A-Za-z]+)\s*\}\}`)
var colorValue = regexp.MustCompile(`^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`)
var lengthValue = regexp.MustCompile(`^(0|[0-9]{1,2}px|[0-4](\.[0-9])?rem)$`)
var fontName = regexp.MustCompile(`^[a-zA-Z ,"-]{1,80}$`)
var tags = strings.Fields("section article header footer div span p strong em b i small h1 h2 h3 h4 h5 h6 ul ol li br hr img figure figcaption blockquote")

func (d presentation) expand(v string) (string, error) {
	var b strings.Builder
	for {
		before, after, ok := strings.Cut(v, "{{")
		b.WriteString(before)
		if !ok {
			return b.String(), nil
		}
		match := fieldAction.FindStringSubmatch("{{" + after)
		if match == nil {
			return "", fmt.Errorf("use only simple presentation fields (no functions, pipelines or control actions)")
		}
		value, ok := d[match[1]]
		if !ok {
			return "", fmt.Errorf("unsupported field .%.48s", match[1])
		}
		if len(value) > 4096 || b.Len() > maxCustomLoginHTMLBytes {
			return "", fmt.Errorf("presentation data too large")
		}
		b.WriteString(value)
		v = after[len(match[0])-2:]
	}
}
func presentationStyle(style string) error {
	for _, part := range strings.Split(style, ";") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		key, v, _ := strings.Cut(part, ":")
		key = strings.TrimSpace(key)
		v = strings.TrimSpace(v)
		valid := false
		switch key {
		case "color", "background-color", "border-color":
			valid = colorValue.MatchString(v)
		case "font-family":
			valid = fontName.MatchString(v)
		case "padding", "margin", "border-radius", "gap", "font-size", "border-width", "line-height":
			fields := strings.Fields(v)
			valid = len(fields) > 0 && len(fields) <= 4
			for _, f := range fields {
				valid = valid && lengthValue.MatchString(f)
			}
		case "font-weight":
			valid = slices.Contains(strings.Fields("normal bold 400 500 600 700 800"), v)
		case "font-style":
			valid = v == "italic" || v == "normal"
		case "display":
			valid = slices.Contains(strings.Fields("block inline inline-block flex grid"), v)
		case "flex-direction":
			valid = v == "row" || v == "column"
		case "flex-wrap":
			valid = v == "wrap" || v == "nowrap"
		case "text-align":
			valid = slices.Contains(strings.Fields("left right center start end"), v)
		case "align-items", "justify-content":
			valid = slices.Contains(strings.Fields("center start end space-between flex-start flex-end"), v)
		case "border-style":
			valid = v == "solid" || v == "dashed"
		}
		if !valid {
			return fmt.Errorf("unsupported style or value for %.48s", key)
		}
	}
	return nil
}
func safeLogo(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && strings.TrimSpace(raw) == raw && u.User == nil && !strings.Contains(raw, "\\") && ((u.Scheme == "https" && u.Hostname() != "") || (strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") && u.Host == ""))
}

// Reconstruct a balanced fragment from accepted tokens. Browser error
// recovery cannot move a closing tag across the built-in form boundary.
func (d presentation) render(src string) (template.HTML, error) {
	if len(src) > maxCustomLoginHTMLBytes || !utf8.ValidString(src) || strings.Count(src, "{{") > 256 {
		return "", fmt.Errorf("use UTF-8, at most 256 KiB and 256 actions")
	}
	z := html.NewTokenizer(strings.NewReader(src))
	var out strings.Builder
	var stack []string
	for n := 0; n < 8192; n++ {
		if out.Len() > 2*maxCustomLoginHTMLBytes {
			return "", fmt.Errorf("expanded layout too large")
		}
		kind := z.Next()
		if kind == html.ErrorToken {
			if z.Err() != io.EOF || len(z.Raw()) != 0 || len(stack) != 0 {
				return "", fmt.Errorf("incomplete or unclosed layout tag")
			}
			return template.HTML(out.String()), nil
		}
		t := z.Token()
		switch kind {
		case html.TextToken:
			text, err := d.expand(t.Data)
			if err != nil {
				return "", err
			}
			out.WriteString(html.EscapeString(text))
		case html.StartTagToken, html.SelfClosingTagToken:
			if !slices.Contains(tags, t.Data) {
				return "", fmt.Errorf("unsupported element <%.40s>, use a layout fragment", t.Data)
			}
			void := t.Data == "br" || t.Data == "hr" || t.Data == "img"
			if !void {
				if kind == html.SelfClosingTagToken || len(stack) >= 32 {
					return "", fmt.Errorf("close non-void tags explicitly, maximum depth 32")
				}
				stack = append(stack, t.Data)
			}
			seen := map[string]bool{}
			for i, a := range t.Attr {
				if seen[a.Key] {
					return "", fmt.Errorf("duplicate attribute %.40s", a.Key)
				}
				seen[a.Key] = true
				v, e := d.expand(a.Val)
				if e != nil {
					return "", e
				}
				switch a.Key {
				case "lang", "title", "aria-label":
				case "dir":
					if v != "ltr" && v != "rtl" && v != "auto" {
						return "", fmt.Errorf("use ltr, rtl or auto")
					}
				case "style":
					if e := presentationStyle(v); e != nil {
						return "", e
					}
				case "alt", "src":
					if t.Data != "img" {
						return "", fmt.Errorf("image attributes require img")
					}
					if a.Key == "src" && (strings.Join(strings.Fields(a.Val), "") != "{{.LogoURL}}" || (v != "" && !safeLogo(v))) {
						return "", fmt.Errorf("use the configured {{.LogoURL}} for img src")
					}
				default:
					return "", fmt.Errorf("unsupported attribute %.40s on <%s>", a.Key, t.Data)
				}
				t.Attr[i].Val = v
			}
			if t.Data == "img" {
				if !seen["src"] {
					return "", fmt.Errorf("image requires {{.LogoURL}}")
				}
				if d["LogoURL"] == "" {
					continue
				}
				t.Attr = append(t.Attr, html.Attribute{Key: "referrerpolicy", Val: "no-referrer"})
			}
			out.WriteString(t.String())
		case html.EndTagToken:
			if len(stack) == 0 || stack[len(stack)-1] != t.Data || len(t.Attr) != 0 {
				return "", fmt.Errorf("unmatched closing tag %.40s", t.Data)
			}
			stack = stack[:len(stack)-1]
			out.WriteString(t.String())
		default:
			return "", fmt.Errorf("remove comments, declarations and document wrappers")
		}
	}
	return "", fmt.Errorf("too many layout tokens")
}
