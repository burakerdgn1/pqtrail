package jcs

import (
	"encoding/json"
	"errors"
	"math"
	"testing"
)

func TestCanonicalizeRFC8785Examples(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{
			name: "rfc8785 section 3.2.2",
			in: `{
  "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
  "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
  "literals": [null, true, false]
}`,
			want: `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`,
		},
		{
			name: "rfc8785 section 3.2.3 sorting",
			in: `{
  "\u20ac": "Euro Sign",
  "\r": "Carriage Return",
  "\ufb33": "Hebrew Letter Dalet With Dagesh",
  "1": "One",
  "\ud83d\ude00": "Emoji: Grinning Face",
  "\u0080": "Control",
  "\u00f6": "Latin Small Letter O With Diaeresis"
}`,
			want: "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"ö\":\"Latin Small Letter O With Diaeresis\",\"€\":\"Euro Sign\",\"😀\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}",
		},
		{name: "nested sort", in: `{"b":{"z":1,"a":[{"y":2,"x":1}]},"a":0}`, want: `{"a":0,"b":{"a":[{"x":1,"y":2}],"z":1}}`},
		{name: "scalar", in: ` "x" `, want: `"x"`},
		{name: "empty containers", in: `{"a":[],"b":{}}`, want: `{"a":[],"b":{}}`},
		{name: "control escapes", in: `"\u0000\u001f\b\f\t\u007f\u2028"`, want: "\"\\u0000\\u001f\\b\\f\\t\u007f\u2028\""},
		{name: "html not escaped", in: `"<&>"`, want: `"<&>"`},
		{name: "surrogate pair key vs BMP key", in: "{\"\uffff\":1,\"\U0001F600\":2}", want: "{\"\U0001F600\":2,\"\uffff\":1}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Canonicalize([]byte(tt.in))
			if err != nil {
				t.Fatalf("Canonicalize: %v", err)
			}
			if string(got) != tt.want {
				t.Fatalf("got  %s\nwant %s", got, tt.want)
			}
			again, err := Canonicalize(got)
			if err != nil || string(again) != string(got) {
				t.Fatalf("not idempotent: %s, %v", again, err)
			}
		})
	}
}

func TestFormatNumberRFC8785AppendixB(t *testing.T) {
	tests := []struct {
		bits uint64
		want string
	}{
		{0x0000000000000000, "0"},
		{0x8000000000000000, "0"},
		{0x0000000000000001, "5e-324"},
		{0x8000000000000001, "-5e-324"},
		{0x7fefffffffffffff, "1.7976931348623157e+308"},
		{0xffefffffffffffff, "-1.7976931348623157e+308"},
		{0x4340000000000000, "9007199254740992"},
		{0xc340000000000000, "-9007199254740992"},
		{0x4430000000000000, "295147905179352830000"},
		{0x44b52d02c7e14af5, "9.999999999999997e+22"},
		{0x44b52d02c7e14af6, "1e+23"},
		{0x44b52d02c7e14af7, "1.0000000000000001e+23"},
		{0x444b1ae4d6e2ef4e, "999999999999999700000"},
		{0x444b1ae4d6e2ef4f, "999999999999999900000"},
		{0x444b1ae4d6e2ef50, "1e+21"},
		{0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"},
		{0x3eb0c6f7a0b5ed8d, "0.000001"},
		{0x41b3de4355555553, "333333333.3333332"},
		{0x41b3de4355555554, "333333333.33333325"},
		{0x41b3de4355555555, "333333333.3333333"},
		{0x41b3de4355555556, "333333333.3333334"},
		{0x41b3de4355555557, "333333333.33333343"},
		{0xbecbf647612f3696, "-0.0000033333333333333333"},
		{0x43143ff3c1cb0959, "1424953923781206.2"},
	}
	for _, tt := range tests {
		got, err := FormatNumber(math.Float64frombits(tt.bits))
		if err != nil {
			t.Fatalf("%#x: %v", tt.bits, err)
		}
		if got != tt.want {
			t.Errorf("%#x: got %s want %s", tt.bits, got, tt.want)
		}
	}
	for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, err := FormatNumber(f); !errors.Is(err, ErrInvalid) {
			t.Errorf("FormatNumber(%v): want ErrInvalid, got %v", f, err)
		}
	}
}

func TestCanonicalizeNumbers(t *testing.T) {
	tests := []struct{ in, want string }{
		{"0", "0"},
		{"-0", "0"},
		{"-0.0", "0"},
		{"1", "1"},
		{"1.0", "1"},
		{"1.5", "1.5"},
		{"-1.5", "-1.5"},
		{"1e21", "1e+21"},
		{"1E+21", "1e+21"},
		{"1e20", "100000000000000000000"},
		{"1e-7", "1e-7"},
		{"1e-6", "0.000001"},
		{"0.000001", "0.000001"},
		{"0.0000001", "1e-7"},
		{"123456789012345680000", "123456789012345680000"},
		{"123456789012345678901", "123456789012345680000"},
		{"5e-324", "5e-324"},
		{"1.7976931348623157e308", "1.7976931348623157e+308"},
		{"333333333.3333333", "333333333.3333333"},
		{"333333333.33333329", "333333333.3333333"},
		{"1.25e-5", "0.0000125"},
		{"12345e-2", "123.45"},
		{"9007199254740993", "9007199254740992"},
		{"1e-400", "0"},
		{"100", "100"},
		{"1.5e300", "1.5e+300"},
	}
	for _, tt := range tests {
		got, err := Canonicalize([]byte(tt.in))
		if err != nil {
			t.Errorf("%s: %v", tt.in, err)
			continue
		}
		if string(got) != tt.want {
			t.Errorf("%s: got %s want %s", tt.in, got, tt.want)
		}
	}
}

func TestCanonicalizeRejects(t *testing.T) {
	tests := map[string]string{
		"empty":                "",
		"whitespace only":      "  ",
		"trailing data":        `{} {}`,
		"trailing comma obj":   `{"a":1,}`,
		"trailing comma arr":   `[1,]`,
		"duplicate key":        `{"a":1,"a":2}`,
		"duplicate key escape": `{"a":1,"\u0061":2}`,
		"duplicate nested":     `[{"x":{"k":1,"k":1}}]`,
		"invalid utf8":         "\"\xff\"",
		"invalid utf8 key":     "{\"\xc3\x28\":1}",
		"overlong utf8":        "\"\xc0\xaf\"",
		"lone high surrogate":  `"\ud800"`,
		"lone low surrogate":   `"\udc00"`,
		"bad pair":             `"\ud800\u0041"`,
		"control char":         "\"a\x01\"",
		"leading zero":         `01`,
		"plus sign":            `+1`,
		"bare dot":             `1.`,
		"dot first":            `.5`,
		"exp no digits":        `1e`,
		"NaN":                  `NaN`,
		"Infinity":             `Infinity`,
		"overflow":             `1e309`,
		"neg overflow":         `-1e400`,
		"single quotes":        `'a'`,
		"bad escape":           `"\x"`,
		"bad literal":          `tru`,
		"unterminated":         `{"a":`,
		"comment":              `{} // x`,
		"bom":                  "\xef\xbb\xbf{}",
		"missing colon":        `{"a" 1}`,
		"nonstring key":        `{1:2}`,
	}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			if out, err := Canonicalize([]byte(in)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("want ErrInvalid, got %q, %v", out, err)
			}
		})
	}
}

func TestCanonicalizeDepthLimit(t *testing.T) {
	deep := make([]byte, 0, 2*(MaxDepth+1))
	for range MaxDepth + 1 {
		deep = append(deep, '[')
	}
	for range MaxDepth + 1 {
		deep = append(deep, ']')
	}
	if _, err := Canonicalize(deep); err == nil {
		t.Fatal("want depth error")
	}
	if _, err := Canonicalize(deep[1 : len(deep)-1]); err != nil {
		t.Fatalf("depth %d should be accepted: %v", MaxDepth, err)
	}
}

func TestCanonicalizeMatchesEncodingJSONSemantics(t *testing.T) {
	in := `{"z":[1,2.5,{"b":"\u00e9","a":null}],"y":true,"x":"tab\there"}`
	out, err := Canonicalize([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	var a, b any
	if err := json.Unmarshal([]byte(in), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out, &b); err != nil {
		t.Fatal(err)
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatalf("semantic mismatch:\n%s\n%s", ja, jb)
	}
}

func FuzzCanonicalize(f *testing.F) {
	for _, s := range []string{
		`{}`, `[]`, `0`, `-0`, `1e21`, `"\ud83d\ude00"`, `{"b":1,"a":[true,false,null]}`,
		`{"numbers":[333333333.33333329,1E30,4.50,2e-3,1e-27]}`, `"\u0000\u001f"`, `{"a":{"a":{"a":[]}}}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		out, err := Canonicalize(data)
		if err != nil {
			return
		}
		if !json.Valid(out) {
			t.Fatalf("output is not valid JSON: %q", out)
		}
		again, err := Canonicalize(out)
		if err != nil {
			t.Fatalf("canonical output rejected: %q: %v", out, err)
		}
		if string(again) != string(out) {
			t.Fatalf("not idempotent:\n%q\n%q", out, again)
		}
	})
}
