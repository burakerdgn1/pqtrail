package pqtrail.pqc_leitlinie_de_test

import data.pqtrail.pqc_leitlinie_de as leitlinie

# Assets shaped like the output of the TLS and key file scanners (F3-5).

scanned_asset(ref, name, cp, props) := {
	"type": "cryptographic-asset", "bom-ref": ref, "name": name, "cryptoProperties": cp,
	"properties": array.concat([{"name": "pqtrail:resolution", "value": "resolved"}], props),
}

keyfile := {"name": "pqtrail:source", "value": "keyfile"}

tls_protocol := scanned_asset(
	"proto", "TLS 1.0", {
		"assetType": "protocol",
		"protocolProperties": {"type": "tls", "version": "1.0", "cipherSuites": [{"name": "TLS_RSA_WITH_RC4_128_SHA"}]},
	},
	[],
)

certificate(name) := scanned_asset("cert", name, {"assetType": "certificate", "certificateProperties": {}}, [keyfile])

key(name, kind, props) := scanned_asset(
	"key", name, {
		"assetType": "related-crypto-material",
		"relatedCryptoMaterialProperties": {"type": kind},
	},
	array.concat([keyfile], props),
)

container := scanned_asset(
	"p12", "PKCS#12", {
		"assetType": "related-crypto-material",
		"relatedCryptoMaterialProperties": {"type": "other"},
	},
	[keyfile],
)

asset_ids(a) := {f.rule_id |
	some f in leitlinie.findings with input as {"bom": {"components": [a]}, "evaluation_date": "2026-12-16"}
}

test_certificate_and_key if {
	asset_ids(certificate("X.509 ECDSA-SHA-256")) == {"LEITLINIE-MEDIUM-RISK"}
	asset_ids(key("private-key RSA-2048", "private-key", [])) == {"LEITLINIE-MEDIUM-RISK"}
}

test_protocol_and_container_are_not_assessed if {
	asset_ids(tls_protocol) == {"LEITLINIE-NOT-ASSESSED"}
	asset_ids(container) == {"LEITLINIE-NOT-ASSESSED"}
}
