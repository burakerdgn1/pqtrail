package rescan

import "testing"

func FuzzParseStatement(f *testing.F) {
	f.Add([]byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"previous-cbom","digest":{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}],"predicateType":"https://pqtrail.dev/rescan-diff/v0.1","predicate":{"previousScanId":"a","newScanId":"b","previousCbomDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","newCbomDigest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","previousEvaluationDigest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","newEvaluationDigest":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","incomplete":false,"new":[],"resolved":[],"unchanged":[],"unverified":[]}}`))
	f.Add([]byte(`{`))
	f.Add([]byte(`{"extra":true}`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseStatement(data)
	})
}

func FuzzDiffInputs(f *testing.F) {
	f.Add([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[]}`), []byte(`{"results":[]}`), []byte(`{"bomFormat":"CycloneDX"}`), []byte(`{`))
	f.Fuzz(func(t *testing.T, prevCBOM, prevEval, nextCBOM, nextEval []byte) {
		_, _ = Diff(
			Scan{ID: "prev", CBOM: prevCBOM, Evaluation: prevEval},
			Scan{ID: "next", CBOM: nextCBOM, Evaluation: nextEval},
		)
	})
}
