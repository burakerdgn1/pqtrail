# Certificates and Mosca's inequality (docs/notes/denetim-2026-12.md, finding
# I4-03). data.json asks the Go side (moscaAllAssets) to compute the
# inequality for certificates and key files too; the rules treat them and
# algorithms of the same scheme alike.
package pqtrail.bafin_am_11_2026_test

import data.pqtrail.bafin_am_11_2026 as am

metadata := data.pqtrail.policy

test_metadata if {
	metadata.name == "bafin-am-11-2026"
	metadata.version == "2026-12-07.2"
	metadata.moscaAllAssets == true
	{[s.document, s.version] | some s in metadata.sources} == {[am.am_document, am.am_version]}
}

mosca_key := object.union(ecdsa, {"bom-ref": "key"})

mosca_cert := object.union(certificate("X.509 ECDSA-SHA-256"), {"bom-ref": "cert"})

mosca_file := {
	"type": "cryptographic-asset",
	"bom-ref": "file",
	"name": "private-key ECDSA-P-256",
	"cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "private-key"}},
}

# [asset_ref, rule_id, deadline] of the findings that carry a deadline.
mosca_rows(crit, mosca) := {[f.asset_ref, f.rule_id, f.deadline] |
	entry := object.union({"criticality": crit}, mosca)
	some f in am.findings with input as {
		"bom": {"components": [mosca_key, mosca_cert, mosca_file]},
		"evaluation_date": default_date,
		"context": {"assets": {"key": entry, "cert": entry, "file": entry}},
	}
	f.deadline != ""
}

test_key_and_certificate_at_risk_get_2030 if {
	mosca_rows("normal", {"mosca": {"atRisk": true}}) == {
		["key", "BAFIN-AM-PRIORITY", "2030-12-31"],
		["cert", "BAFIN-AM-PRIORITY", "2030-12-31"],
		["file", "BAFIN-AM-PRIORITY", "2030-12-31"],
	}
}

test_key_and_certificate_not_at_risk_get_2035 if {
	every mosca in [{"mosca": {"atRisk": false}}, {}] {
		mosca_rows("normal", mosca) == {
			["key", "BAFIN-AM-MIGRATION", "2035-12-31"],
			["cert", "BAFIN-AM-MIGRATION", "2035-12-31"],
			["file", "BAFIN-AM-MIGRATION", "2035-12-31"],
		}
	}
}

test_key_and_certificate_none_ignore_mosca if {
	mosca_rows("none", {"mosca": {"atRisk": true}}) == {
		["key", "BAFIN-AM-NONE", "2035-12-31"],
		["cert", "BAFIN-AM-NONE", "2035-12-31"],
		["file", "BAFIN-AM-NONE", "2035-12-31"],
	}
}

test_mosca_does_not_reach_pq_certificate if {
	fs := am.findings with input as {
		"bom": {"components": [certificate("X.509 ML-DSA-65")]},
		"evaluation_date": default_date,
		"context": {"assets": {"cert": {"criticality": "normal", "mosca": {"atRisk": true}}}},
	}
	not "BAFIN-AM-PRIORITY" in ids(fs)
}

# "Data shelf life" is not what a certificate or a key has.
test_mosca_reason_names_the_kind_of_asset if {
	fs := am.findings with input as {
		"bom": {"components": [mosca_key, mosca_cert, mosca_file]},
		"evaluation_date": default_date,
		"context": {"assets": {r: {"criticality": "normal", "mosca": {"atRisk": true}} | some r in ["key", "cert", "file"]}},
	}
	reason := {f.asset_ref: contains(f.message, "(data shelf life plus migration time") | some f in fs; f.rule_id == "BAFIN-AM-PRIORITY"}
	reason == {"key": true, "cert": false, "file": false}
	every f in [g | some g in fs; g.rule_id == "BAFIN-AM-PRIORITY"; g.asset_ref != "key"] {
		contains(f.message, "the time it must stay trustworthy, taken from the data shelf life of the context")
	}
}
