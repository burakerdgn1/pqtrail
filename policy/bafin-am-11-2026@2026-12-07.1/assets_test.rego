package pqtrail.bafin_am_11_2026_test

import data.pqtrail.bafin_am_11_2026 as am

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
	some f in am.findings with input as {"bom": {"components": [a]}, "evaluation_date": "2026-12-16"}
}

test_classical_certificate if {
	asset_ids(certificate("X.509 ECDSA-SHA-256")) == {"BAFIN-AM-MIGRATION", "BAFIN-AM-CERT-SIGNATURE-RISK"}
}

test_pq_certificate_has_no_signature_risk if {
	not "BAFIN-AM-CERT-SIGNATURE-RISK" in asset_ids(certificate("X.509 ML-DSA-65"))
}

test_rsa_key_has_no_certificate_finding if {
	asset_ids(key("private-key RSA-2048", "private-key", [])) == {"BAFIN-AM-MIGRATION"}
}

test_protocol_and_container_are_open_inventory_items if {
	asset_ids(tls_protocol) == {"BAFIN-AM-INVENTORY"}
	asset_ids(container) == {"BAFIN-AM-INVENTORY"}
}
