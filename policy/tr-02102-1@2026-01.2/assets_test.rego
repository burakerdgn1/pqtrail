package pqtrail.tr02102_1_test

import data.pqtrail.tr02102_1 as tr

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
	some f in tr.findings with input as {"bom": {"components": [a]}, "evaluation_date": "2026-12-16"}
}

test_tls_protocol_is_scoped_to_tr02102_2 if {
	asset_ids(tls_protocol) == {"TR02102-1-TLS-SCOPE"}
}

test_other_protocol_stays_not_covered if {
	p := scanned_asset("p", "SSH", {"assetType": "protocol", "protocolProperties": {"type": "ssh"}}, [])
	asset_ids(p) == {"TR02102-1-NOT-COVERED"}
}

test_certificate_is_a_signature_not_a_key_agreement if {
	asset_ids(certificate("X.509 RSASSA-PKCS1-SHA-256")) == {"TR02102-1-CLASSIC-SIG"}
}

test_certificate_sha1 if {
	asset_ids(certificate("X.509 RSASSA-PKCS1-SHA-1")) == {"TR02102-1-SHA1", "TR02102-1-CLASSIC-SIG"}
}

test_certificate_ecdsa if {
	asset_ids(certificate("X.509 ECDSA-SHA-256")) == {"TR02102-1-CLASSIC-SIG"}
}

test_certificate_pq_is_not_silently_passed if {
	asset_ids(certificate("X.509 ML-DSA-65")) == {"TR02102-1-NOT-COVERED"}
}

test_rsa_private_key_unencrypted if {
	"TR02102-1-PRIVATE-KEY-STORAGE" in asset_ids(key("private-key RSA-4096", "private-key", []))
}

test_rsa_private_key_in_image if {
	image := [{"name": "pqtrail:source", "value": "image"}]
	k := object.union(key("private-key RSA-4096", "private-key", []), {"properties": image})
	"TR02102-1-PRIVATE-KEY-STORAGE" in asset_ids(k)
}

test_rsa_private_key_left_in_image_layer if {
	left := [{"name": "pqtrail:source", "value": "image"}, {"name": "pqtrail:layer.deleted", "value": "true"}]
	k := object.union(key("private-key RSA-4096", "private-key", []), {"properties": left})
	some f in tr.findings with input as {"bom": {"components": [k]}, "evaluation_date": "2026-12-15"}
	f.rule_id == "TR02102-1-PRIVATE-KEY-STORAGE"
	contains(f.message, "left in an image layer")
}

test_rsa_private_key_encrypted if {
	enc := [{"name": "pqtrail:encrypted", "value": "true"}]
	not "TR02102-1-PRIVATE-KEY-STORAGE" in asset_ids(key("private-key RSA-4096", "private-key", enc))
}

test_storage_rule_is_for_rsa_private_keys_only if {
	not "TR02102-1-PRIVATE-KEY-STORAGE" in asset_ids(key("public-key RSA-4096", "public-key", []))
	not "TR02102-1-PRIVATE-KEY-STORAGE" in asset_ids(key("private-key ECDSA-P-256", "private-key", []))
}

test_container_is_not_silently_passed if {
	asset_ids(container) == {"TR02102-1-NOT-COVERED"}
}
