# Regression tests for docs/notes/review-F2-B.md (B1, B10, B11).
package pqtrail.pqc_leitlinie_de_test

import data.pqtrail.pqc_leitlinie_de as leitlinie

# A contradiction is reported as not assessed and keeps the classical reading.
test_b1_classical_asset_with_pq_text if {
	every a in [
		asset("ECDH-P-192 (pre-ML-KEM-768 legacy)", {"primitive": "key-agree", "algorithmFamily": "ECDH", "ellipticCurve": "nist/P-192"}),
		asset("ML-KEM-768", {"primitive": "kem", "algorithmFamily": "ECDH"}),
		asset("ML-KEM-768", {"primitive": "kem", "ellipticCurve": "nist/P-192"}),
		asset("ML-KEM-768", {"primitive": "kem", "curve": "nist/P-192"}),
		asset("X25519MLKEM768", {"primitive": "kem", "algorithmFamily": "RSAES-PKCS1"}),
		asset("X25519MLKEM768", {"primitive": "key-agree", "algorithmFamily": "ECDH", "ellipticCurve": "nist/P-192"}),
		asset("ECDH-P-256", {"primitive": "kem", "algorithmFamily": "ML-KEM"}),
	] {
		ids(run(a)) == {"LEITLINIE-MEDIUM-RISK", "LEITLINIE-NOT-ASSESSED"}
		not leitlinie.is_pq(a)
	}
}

test_b1_names_at_token_boundaries if {
	every n in ["Entrust-RSA-2048", "CENTRUST-RSA-4096", "SHQC-ECDSA-P-256"] {
		every p in ["pke", "other", "unknown"] {
			ids(run(asset(n, {"primitive": p}))) == {"LEITLINIE-MEDIUM-RISK"}
		}
	}
}

test_b1_contradicted_pq_without_classical_part if {
	every a in [
		asset("ML-KEM-768", {"primitive": "hash"}),
		asset("ML-KEM-768", {"primitive": "kem", "algorithmFamily": "AES"}),
		asset("not ML-KEM-768 yet", {"primitive": "kem"}),
	] {
		ids(run(a)) == {"LEITLINIE-NOT-ASSESSED"}
	}
}

test_b10_everything_unknown_is_reported if {
	cert := object.union(asset("example.org", {}), {"cryptoProperties": {"assetType": "certificate"}})
	proto := object.union(asset("TLSv1.0", {}), {"cryptoProperties": {"assetType": "protocol"}})
	key := object.union(asset("ML-KEM-768", {}), {"cryptoProperties": {"assetType": "related-crypto-material"}})
	every a in [
		asset("RS256", {"primitive": "other"}),
		asset("RS256", {"primitive": "unknown"}),
		asset("RS256", {}),
		asset("KEM combiner", {"primitive": "combiner"}),
		unresolved, cert, proto, key,
	] {
		fs := run(a)
		ids(fs) == {"LEITLINIE-NOT-ASSESSED"}
		pick(fs, "LEITLINIE-NOT-ASSESSED").severity == "medium"
		pick(run_ctx(a, ctx("none"), default_date), "LEITLINIE-NOT-ASSESSED").severity == "info"
	}
	ids(run(asset("Diffie-Hellman", {}))) == {"LEITLINIE-MEDIUM-RISK"}
}

test_b10_known_symmetric_is_silent if {
	every a in [
		sha256, aes,
		asset("AES-256-GCM", {}),
		asset("SHA-256", {"primitive": "unknown"}),
		asset("foo", {"primitive": "other", "algorithmFamily": "ChaCha20"}),
		asset("CSPRNG", {"primitive": "drbg"}),
	] {
		run(a) == set()
	}
}

test_b11_nested_components if {
	rsa := object.union(rsa2048, {"bom-ref": "deep"})
	every bom in [
		{"components": [{"type": "library", "name": "l", "components": [rsa]}]},
		{"components": [{"type": "library", "name": "l", "components": [{"type": "library", "name": "m", "components": [rsa]}]}]},
		{"metadata": {"component": {"type": "application", "name": "a", "components": [rsa]}}},
	] {
		fs := leitlinie.findings with input as {"bom": bom, "evaluation_date": default_date}
		{[f.asset_ref, f.rule_id] | some f in fs} == {["deep", "LEITLINIE-MEDIUM-RISK"]}
	}
}

# The limit is pqtrail's, not a statement of the guideline.
test_not_assessed_source if {
	f := pick(run(unresolved), "LEITLINIE-NOT-ASSESSED")
	f.source.document == "pqtrail policy pqc-leitlinie-de"
	f.source.version == "2026-09-11"
	f.deadline == ""
}

# The scanner copies unknown curve names from the scanned source: a
# post-quantum token there is no hybrid (TestMoscaAgrees compares with
# internal/mosca).
test_curve_name_is_no_pq_marker if {
	every row in [["ECDH", "key-agree"], ["ECDSA", "signature"]] {
		every curve in ["hqc-ntru", "ML-DSA-65", "mlkem768", "x25519-mlkem768", "falcon512"] {
			a := asset(sprintf("%s-%s", [row[0], curve]), {"primitive": row[1], "algorithmFamily": row[0]})
			ids(run(a)) == {"LEITLINIE-MEDIUM-RISK", "LEITLINIE-NOT-ASSESSED"}
		}
	}
}
