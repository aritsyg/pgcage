package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// CageSpec contains the argument definitions from a validated pgcage spec.
type CageSpec struct {
	Verbs map[string]VerbSpec `json:"verbs"`
}

type VerbSpec struct {
	Args map[string]ArgSpec `json:"args"`
}

type ArgSpec struct {
	Type   string   `json:"type"`
	Min    int64    `json:"min"`
	Max    int64    `json:"max"`
	MaxLen int      `json:"max_len"`
	Values []string `json:"values"`
	Format string   `json:"format"`
	// Installed defaults are non-null JSON scalars. A nil default marks a required field.
	Default any `json:"default"`
}

const maxSafeInt = 9007199254740991

var (
	pgUUID     = regexp.MustCompile(`(?i)^[0-9a-f]{4}(?:-?[0-9a-f]{4}){7}$`)
	argFormats = map[string]*regexp.Regexp{
		"slug":        regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`),
		"e164":        regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`),
		"ascii_token": regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`),
	}
)

func canonicalUUID(value string) (string, bool) {
	if strings.HasPrefix(value, "{") && strings.HasSuffix(value, "}") {
		value = value[1 : len(value)-1]
	}
	if !pgUUID.MatchString(value) {
		return "", false
	}
	s := strings.ToLower(strings.ReplaceAll(value, "-", ""))
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:], true
}

// forbiddenText is exactly PostgreSQL's pgcage._arg_text: C0 and C1 controls but tab / LF / CR, the Arabic letter
// mark, zero-width and bidi controls, the word joiner, the BOM and the Unicode tag block.
func forbiddenText(r rune) bool {
	return (r < 32 && r != '\t' && r != '\n' && r != '\r') || (r >= 0x7f && r <= 0x9f) || r == 0x061c ||
		(r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || r == 0x2060 ||
		(r >= 0x2066 && r <= 0x2069) || r == 0xfeff || (r >= 0xe0000 && r <= 0xe007f)
}

func intArg(value any) (int64, bool) {
	switch n := value.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case int32:
		return int64(n), true
	case float64:
		if n >= -maxSafeInt && n <= maxSafeInt && math.Trunc(n) == n {
			return int64(n), true
		}
	}
	return 0, false
}

func decodeArg(arg ArgSpec, value any) (any, bool) {
	s, isString := value.(string)
	switch arg.Type {
	case "int":
		n, ok := intArg(value)
		return n, ok && n >= -maxSafeInt && n <= maxSafeInt && n >= arg.Min && n <= arg.Max
	case "bool":
		b, ok := value.(bool)
		return b, ok
	case "text":
		return s, isString && utf8.RuneCountInString(s) <= arg.MaxLen && strings.IndexFunc(s, forbiddenText) < 0
	case "enum":
		for _, choice := range arg.Values {
			if isString && s == choice {
				return s, true
			}
		}
	case "uuid":
		return canonicalUUID(s)
	case "format":
		pattern := argFormats[arg.Format]
		return s, isString && len(s) <= arg.MaxLen && pattern != nil && pattern.MatchString(s)
	}
	return nil, false
}

// CanonicalArgsJSON hashes only validated args. Pass an empty map for omitted request
// args. A nil map represents explicit JSON null. Numeric inputs are typed values
// (ints or decoded float64s); raw JSON numeric spellings need server-side validation.
func CanonicalArgsJSON(spec CageSpec, verb string, args map[string]any) (string, error) {
	v, ok := spec.Verbs[verb]
	if !ok {
		return "", fmt.Errorf("unknown verb %q", verb)
	}
	raw, err := renderPGJSON(args)
	if args == nil || err != nil || len(raw) > 8192 {
		return "", fmt.Errorf("BAD_ARGS:shape")
	}
	for name := range args {
		if _, ok := v.Args[name]; !ok {
			return "", fmt.Errorf("BAD_ARGS:unknown_key")
		}
	}
	names := make([]string, 0, len(v.Args))
	for name, def := range v.Args {
		if def.Default == nil && args[name] == nil {
			return "", fmt.Errorf("BAD_ARGS:missing_required")
		}
		names = append(names, name)
	}
	sort.Strings(names) // Match the compiled decoder's order for field errors.
	fields := make(map[string]any, len(names))
	for _, name := range names {
		def := v.Args[name]
		value, present := args[name]
		if !present {
			fields[name] = def.Default
			continue
		}
		decoded, valid := decodeArg(def, value)
		if !valid {
			return "", fmt.Errorf("BAD_ARGS:%s", name)
		}
		fields[name] = decoded
	}
	return renderPGJSON(fields)
}

func ArgsSHA256Hex(spec CageSpec, verb string, args map[string]any) (string, error) {
	canonical, err := CanonicalArgsJSON(spec, verb, args)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(digest[:]), nil
}

func renderPGJSON(value any) (string, error) {
	var out strings.Builder
	if err := writePGJSON(&out, value, 0); err != nil {
		return "", err
	}
	return out.String(), nil
}

func writePGJSON(out *strings.Builder, value any, depth int) error {
	if depth > 512 {
		return fmt.Errorf("JSON nesting too deep")
	}
	switch v := value.(type) {
	case nil:
		out.WriteString("null")
	case string:
		return writePGString(out, v)
	case bool:
		out.WriteString(strconv.FormatBool(v))
	case int, int32, int64:
		n, _ := intArg(v)
		out.WriteString(strconv.FormatInt(n, 10))
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("non-finite JSON number")
		}
		if v == 0 {
			v = 0 // PostgreSQL erases the sign on zero.
		}
		out.WriteString(strconv.FormatFloat(v, 'f', -1, 64))
	case []any:
		if v == nil {
			out.WriteString("null")
			return nil
		}
		out.WriteByte('[')
		for i, item := range v {
			if i != 0 {
				out.WriteString(", ")
			}
			if err := writePGJSON(out, item, depth+1); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case map[string]any:
		if v == nil {
			out.WriteString("null")
			return nil
		}
		keys := make([]string, 0, len(v))
		for name := range v {
			keys = append(keys, name)
		}
		sort.Slice(keys, func(i, j int) bool {
			a, b := keys[i], keys[j]
			if len(a) != len(b) {
				return len(a) < len(b)
			}
			return a < b
		})
		out.WriteByte('{')
		for i, name := range keys {
			if i != 0 {
				out.WriteString(", ")
			}
			if err := writePGString(out, name); err != nil {
				return err
			}
			out.WriteString(": ")
			if err := writePGJSON(out, v[name], depth+1); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JSON value type %T", value)
	}
	return nil
}

func writePGString(out *strings.Builder, value string) error {
	if !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
		return fmt.Errorf("invalid JSONB string")
	}
	out.WriteByte('"')
	for _, r := range value {
		switch r {
		case '"', '\\':
			out.WriteByte('\\')
			out.WriteRune(r)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(out, `\u%04x`, r)
			} else {
				out.WriteRune(r)
			}
		}
	}
	out.WriteByte('"')
	return nil
}
