package fingerprint

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"

	"pqtrail/internal/jcs"
)

// Location is one element of a finding fingerprint's location multiset.
// The concrete types are CodeLocation, SPKILocation, CertLocation,
// TLSLocation and ImageLocation.
type Location interface {
	object() any
	validate() error
}

// CodeLocation is a source occurrence identified by path and snippet hash.
type CodeLocation struct {
	Path    string
	Snippet string
}

func (l CodeLocation) validate() error {
	if !digestRE.MatchString(l.Snippet) {
		return errors.New("fingerprint: malformed snippet digest")
	}
	return nil
}

func (l CodeLocation) object() any {
	return struct {
		Kind    string `json:"kind"`
		Path    string `json:"path"`
		Snippet string `json:"snippet"`
	}{Kind: "code", Path: l.Path, Snippet: l.Snippet}
}

// SPKILocation is a key file identified by path and SubjectPublicKeyInfo hash.
type SPKILocation struct {
	Path string
	SPKI string
}

func (l SPKILocation) validate() error {
	if !digestRE.MatchString(l.SPKI) {
		return errors.New("fingerprint: malformed spki digest")
	}
	return nil
}

func (l SPKILocation) object() any {
	return struct {
		Kind string `json:"kind"`
		Path string `json:"path"`
		SPKI string `json:"spki"`
	}{Kind: "spki", Path: l.Path, SPKI: l.SPKI}
}

// CertLocation is a certificate file identified by path and certificate hash.
type CertLocation struct {
	Path string
	Cert string
}

func (l CertLocation) validate() error {
	if !digestRE.MatchString(l.Cert) {
		return errors.New("fingerprint: malformed certificate digest")
	}
	return nil
}

func (l CertLocation) object() any {
	return struct {
		Kind string `json:"kind"`
		Path string `json:"path"`
		Cert string `json:"cert"`
	}{Kind: "cert", Path: l.Path, Cert: l.Cert}
}

// TLSLocation is a TLS endpoint. ServerName is empty when the scan recorded no SNI.
type TLSLocation struct {
	Endpoint   string
	ServerName string
}

func (l TLSLocation) validate() error { return nil }

func (l TLSLocation) object() any {
	return struct {
		Endpoint   string `json:"endpoint"`
		Kind       string `json:"kind"`
		ServerName string `json:"serverName"`
	}{Endpoint: l.Endpoint, Kind: "tls", ServerName: l.ServerName}
}

// ImageLocation is a file inside an OCI image, identified by image name, path
// and either a certificate or SPKI hash.
type ImageLocation struct {
	Image       string
	Path        string
	Fingerprint string
}

func (l ImageLocation) validate() error {
	if !digestRE.MatchString(l.Fingerprint) {
		return errors.New("fingerprint: malformed image digest")
	}
	return nil
}

func (l ImageLocation) object() any {
	return struct {
		Fingerprint string `json:"fingerprint"`
		Image       string `json:"image"`
		Kind        string `json:"kind"`
		Path        string `json:"path"`
	}{Fingerprint: l.Fingerprint, Image: l.Image, Kind: "image", Path: l.Path}
}

// Fingerprint is sha256 of the RFC 8785 encoding of
// {"asset","locations","rule","ruleContent","v":1}.
// locations is sorted by each location's canonical JSON so that order does
// not matter; duplicate locations are kept.
func Fingerprint(asset, ruleID, ruleContent string, locs []Location) (string, error) {
	canon, err := canonical(asset, ruleID, ruleContent, locs)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// canonical returns the RFC 8785 JSON that Fingerprint hashes.
func canonical(asset, ruleID, ruleContent string, locs []Location) ([]byte, error) {
	if !digestRE.MatchString(ruleContent) {
		return nil, errors.New("fingerprint: malformed rule content digest")
	}
	type item struct {
		canon []byte
		obj   any
	}
	items := make([]item, len(locs))
	for i, loc := range locs {
		if loc == nil {
			return nil, errors.New("fingerprint: nil location")
		}
		if err := loc.validate(); err != nil {
			return nil, err
		}
		raw, err := json.Marshal(loc.object())
		if err != nil {
			return nil, err
		}
		c, err := jcs.Canonicalize(raw)
		if err != nil {
			return nil, err
		}
		items[i] = item{canon: c, obj: loc.object()}
	}
	sort.Slice(items, func(i, j int) bool {
		return bytes.Compare(items[i].canon, items[j].canon) < 0
	})
	arr := make([]any, len(items))
	for i, it := range items {
		arr[i] = it.obj
	}
	doc := struct {
		Asset       string `json:"asset"`
		Locations   []any  `json:"locations"`
		Rule        string `json:"rule"`
		RuleContent string `json:"ruleContent"`
		V           int    `json:"v"`
	}{
		Asset: asset, Locations: arr, Rule: ruleID, RuleContent: ruleContent, V: 1,
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	out, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, err
	}
	return out, nil
}
