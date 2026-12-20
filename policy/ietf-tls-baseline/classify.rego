# Which assets of a CycloneDX 1.7 CBOM describe TLS, and what they name.
package pqtrail.ietf_tls_baseline

crypto_assets contains a if {
	some root in [
		object.get(input, ["bom", "components"], []),
		{"components": [object.get(input, ["bom", "metadata", "component"], {})]},
	]
	walk(root, [path, a])
	a.type == "cryptographic-asset"
	every step in path {
		component_step(step)
	}
}

component_step(step) if is_number(step)

component_step("components")

props(a, k) := {p.value | some p in object.get(a, "properties", []); p.name == k}

unresolved(a) if upper(object.get(a, "name", "")) == "UNRESOLVED"

unresolved(a) if "unresolved" in props(a, "pqtrail:resolution")

asset_type(a) := object.get(a, ["cryptoProperties", "assetType"], "algorithm")

primitive(a) := object.get(a, ["cryptoProperties", "algorithmProperties", "primitive"], "")

# ---------------------------------------------------------------------------
# TLS protocol assets
# ---------------------------------------------------------------------------

is_tls_protocol(a) if {
	asset_type(a) == "protocol"
	object.get(a, ["cryptoProperties", "protocolProperties", "type"], "") == "tls"
}

# Both the structured version and a version in the name count: if they disagree
# each is assessed, so the weaker one is never lost.
versions(a) := {v |
	v := object.get(a, ["cryptoProperties", "protocolProperties", "version"], "")
	v != ""
} | {v |
	some m in regex.find_all_string_submatch_n(`(?i)^(?:TLS|SSL)[ v]*([0-9](?:\.[0-9])?)$`, object.get(a, "name", ""), 1)
	v := m[1]
}

suites(a) := {n |
	some s in object.get(a, ["cryptoProperties", "protocolProperties", "cipherSuites"], [])
	n := object.get(s, "name", "")
	n != ""
}

# ---------------------------------------------------------------------------
# TLS key agreement groups
# ---------------------------------------------------------------------------

# An occurrence is a TLS one if the code scanner read it from a TLS API call, or
# the server probe saw it used for the key exchange of a handshake.
tls_occurrence(o) if regex.match(`^node:(tls|https|http2)\.`, object.get(o, "additionalContext", ""))

tls_occurrence(o) if regex.match(`^tls:([a-z-]+,)*key-exchange([ ,]|$)`, object.get(o, "additionalContext", ""))

tls_occurrences(a) := [o |
	some o in object.get(a, ["evidence", "occurrences"], [])
	tls_occurrence(o)
]

is_tls_group(a) if {
	asset_type(a) == "algorithm"
	primitive(a) in {"key-agree", "kem"}
	count(tls_occurrences(a)) > 0
}

group_name(a) := regex.replace(lower(object.get(a, "name", "")), `tls13$`, "")

# ---------------------------------------------------------------------------
# Predicates used by `pqtrail export cbomkit`
# ---------------------------------------------------------------------------

pq_groups := {"x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024", "ml-kem-512", "ml-kem-768", "ml-kem-1024", "mlkem1024"}

is_pq(a) if {
	is_tls_group(a)
	group_name(a) in pq_groups
}

conflicting(a) if {
	is_tls_protocol(a)
	count(versions(a)) > 1
}

quantum_vulnerable(a) if {
	is_tls_group(a)
	not unresolved(a)
	not is_pq(a)
}
