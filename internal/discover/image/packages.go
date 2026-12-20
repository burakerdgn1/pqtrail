package image

import (
	"regexp"
	"strings"

	"pqtrail/internal/cbom"
)

const (
	typeLibrary    = "library"
	maxPackageName = 200
)

// Binary package names of cryptographic libraries (and the OpenSSL tools).
var cryptoPackages = map[string]*regexp.Regexp{
	"dpkg": regexp.MustCompile(`^(openssl|libssl[0-9][0-9.]*(t64)?|libgnutls(30|28|-deb0-28)(t64)?|libgcrypt(11|20)(t64)?|` +
		`libnss3|libsodium[0-9]+|libmbed(tls|crypto|x509)[0-9-]+(t64)?|libwolfssl[0-9]+(t64)?|libnettle[0-9]+(t64)?|` +
		`libhogweed[0-9]+(t64)?|libcrypto\+\+[0-9]+(v5)?(t64)?|libbotan-[0-9-]+(t64)?|android-libboringssl)$`),
	"apk": regexp.MustCompile(`^(openssl|libssl[0-9][0-9.]*|libcrypto[0-9][0-9.]*|gnutls|libgcrypt|nss|libsodium|` +
		`mbedtls[0-9]*|libmbed(tls|crypto|x509)[0-9]*|wolfssl|libwolfssl|nettle|libressl|libressl[0-9.]*-lib(ssl|crypto|tls)|` +
		`crypto\+\+|botan[0-9]*(-libs)?|boringssl)$`),
}

// packageDB names the package manager whose database p is, or "".
func packageDB(p string) string {
	switch {
	case p == "var/lib/dpkg/status":
		return "dpkg"
	case strings.HasPrefix(p, "var/lib/dpkg/status.d/") && !strings.HasSuffix(p, ".md5sums"):
		return "dpkg"
	case p == "lib/apk/db/installed" || p == "usr/lib/apk/db/installed":
		return "apk"
	}
	return ""
}

// libraries adds the cryptographic libraries listed in a package database. No
// algorithm is inferred from a name or version.
func (s *scanner) libraries(loc, p string, data []byte) {
	manager := packageDB(p)
	nameKey, versionKey := "Package: ", "Version: "
	if manager == "apk" {
		nameKey, versionKey = "P:", "V:"
	}
	var name, version string
	installed, records := true, 0
	flush := func() {
		if name != "" {
			records++
		}
		if installed && len(name) <= maxPackageName && len(version) <= maxPackageName && cryptoPackages[manager].MatchString(name) {
			s.library(loc, manager, name, strings.ToValidUTF8(version, "\uFFFD"))
		}
		name, version, installed = "", "", true
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			flush()
		} else if v, ok := strings.CutPrefix(line, nameKey); ok {
			name = v
		} else if v, ok := strings.CutPrefix(line, versionKey); ok {
			version = v
		} else if v, ok := strings.CutPrefix(line, "Status: "); ok && manager == "dpkg" {
			fields := strings.Fields(v)
			installed = len(fields) > 0 && fields[len(fields)-1] == "installed"
		}
	}
	flush()
	if records == 0 && len(data) > 0 {
		s.skip("packageDB", loc)
	}
}

func (s *scanner) library(loc, manager, name, version string) {
	size := 2*len(loc) + 600
	if s.output+size > maxOutputBytes {
		s.skip("outputCap", loc)
		return
	}
	s.output += size
	s.bom.Components = append(s.bom.Components, cbom.Component{
		Type: typeLibrary, BOMRef: "lib:" + manager + ":" + name + "@" + version, Name: name, Version: version,
		Evidence: &cbom.Evidence{Occurrences: []cbom.Occurrence{{Location: loc}}},
		Properties: []cbom.Property{
			{Name: propManager, Value: manager}, {Name: cbom.PropSource, Value: sourceImage},
		},
	})
}
