package evidence

import (
	"errors"
	"strings"
	"testing"
)

func TestStatementConstructors(t *testing.T) {
	cbomD := DigestOf([]byte("cbom"))
	resD := DigestOf([]byte("result"))
	repD := DigestOf([]byte("report"))

	st, err := NewEvaluationStatement(resD, cbomD, EvaluationPredicate{Engine: "opa"})
	if err != nil {
		t.Fatal(err)
	}
	if st.Type != StatementType || st.PredicateType != PredicateEvaluation {
		t.Fatalf("bad statement %+v", st)
	}
	if d, _ := st.SubjectDigest(SubjectCBOM); "sha256:"+d != cbomD {
		t.Fatal("cbom subject missing")
	}
	var p EvaluationPredicate
	if err := st.DecodePredicate(&p); err != nil {
		t.Fatal(err)
	}
	if p.CBOMDigest != cbomD || p.ResultDigest != resD {
		t.Fatalf("predicate digests not filled: %+v", p)
	}
	b, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"evaluation-result","digest":{"sha256":"`) {
		t.Fatalf("unexpected encoding %s", b)
	}
	st2, err := ParseStatement(b)
	if err != nil {
		t.Fatal(err)
	}
	if b2, _ := st2.Marshal(); string(b2) != string(b) {
		t.Fatal("statement encoding not stable")
	}

	if _, err := NewReportStatement(repD, resD, ReportPredicate{Format: "markdown"}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewCBOMStatement("sha256:XYZ", CBOMPredicate{}); !errors.Is(err, ErrMalformedStatement) {
		t.Fatalf("bad digest accepted: %v", err)
	}
	if _, err := NewCBOMStatement(strings.ToUpper(cbomD[7:]), CBOMPredicate{}); !errors.Is(err, ErrMalformedStatement) {
		t.Fatalf("uppercase digest accepted: %v", err)
	}
}

func TestParseStatementStrict(t *testing.T) {
	h := strings.Repeat("a", 64)
	valid := `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"x","digest":{"sha256":"` + h + `"}}],"predicateType":"t","predicate":{}}`
	if _, err := ParseStatement([]byte(valid)); err != nil {
		t.Fatalf("valid statement rejected: %v", err)
	}
	bad := []string{
		strings.Replace(valid, `"predicate":{}`, `"predicate":{},"x":1`, 1),
		strings.Replace(valid, `Statement/v1`, `Statement/v0.1`, 1),
		strings.Replace(valid, `"_type"`, `"_Type"`, 1),
		strings.Replace(valid, `"predicate":{}`, `"predicate":[]`, 1),
		strings.Replace(valid, `"predicate":{}`, `"predicate":null`, 1),
		strings.Replace(valid, `"predicateType":"t"`, `"predicateType":""`, 1),
		strings.Replace(valid, `"sha256"`, `"sha512"`, 1),
		strings.Replace(valid, h, h[:63], 1),
		strings.Replace(valid, `"name":"x"`, `"name":""`, 1),
		strings.Replace(valid, `[{"name":"x","digest":{"sha256":"`+h+`"}}]`, `[]`, 1),
		strings.Replace(valid, `[{"name":"x","digest":{"sha256":"`+h+`"}}]`, `[{"name":"x","digest":{"sha256":"`+h+`"}},{"name":"x","digest":{"sha256":"`+h+`"}}]`, 1),
		valid + "x",
	}
	for _, b := range bad {
		if _, err := ParseStatement([]byte(b)); !errors.Is(err, ErrMalformedStatement) {
			t.Errorf("ParseStatement(%s) = %v, want ErrMalformedStatement", b, err)
		}
	}
}
