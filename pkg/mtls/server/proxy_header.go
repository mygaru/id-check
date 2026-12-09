package server

import (
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// proxyCertInfo is the leaf certificate as described by the reverse proxy in
// X-Forwarded-Tls-Client-Cert-Info.
type proxyCertInfo struct {
	CommonName   string
	SAN          string
	SerialNumber *big.Int
	NotBefore    time.Time
	NotAfter     time.Time
}

// parseProxyCertInfo parses the URL-encoded X-Forwarded-Tls-Client-Cert-Info
// value and returns its first (leaf) certificate. After decoding it looks like:
//
//	Subject="C=UA,O=myGaru,CN=<id>";Issuer="...";SerialNumber="...";NB="...";NA="...";SAN="<id>",Subject="...";...
//
// Certificates are separated by commas and fields by semicolons, both outside
// double quotes (quoted values contain commas themselves).
func parseProxyCertInfo(header string) (*proxyCertInfo, error) {
	decoded, err := url.QueryUnescape(header)
	if err != nil {
		return nil, fmt.Errorf("url-decoding: %w", err)
	}

	certs, err := splitUnquoted(decoded, ',')
	if err != nil {
		return nil, err
	}

	leaf := strings.TrimSpace(certs[0])
	if leaf == "" {
		return nil, errors.New("empty certificate info")
	}

	parts, err := splitUnquoted(leaf, ';')
	if err != nil {
		return nil, err
	}

	fields := make(map[string]string, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		key, val, ok := strings.Cut(p, "=")
		if !ok {
			return nil, fmt.Errorf("malformed field %q", p)
		}
		val = strings.TrimSpace(val)
		if len(val) < 2 || val[0] != '"' || val[len(val)-1] != '"' {
			return nil, fmt.Errorf("field %s: value not quoted", key)
		}
		fields[strings.TrimSpace(key)] = val[1 : len(val)-1]
	}

	info := &proxyCertInfo{
		CommonName: dnAttr(fields["Subject"], "CN"),
		SAN:        fields["SAN"],
	}
	if info.CommonName == "" {
		return nil, errors.New("no CN in Subject")
	}

	serial, ok := new(big.Int).SetString(fields["SerialNumber"], 10)
	if !ok {
		return nil, fmt.Errorf("invalid SerialNumber %q", fields["SerialNumber"])
	}
	info.SerialNumber = serial

	if info.NotBefore, err = unixField(fields, "NB"); err != nil {
		return nil, err
	}
	if info.NotAfter, err = unixField(fields, "NA"); err != nil {
		return nil, err
	}

	return info, nil
}

// splitUnquoted splits s on sep, ignoring separators inside double quotes.
func splitUnquoted(s string, sep byte) ([]string, error) {
	var out []string
	inQuotes := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			inQuotes = !inQuotes
		case sep:
			if !inQuotes {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	if inQuotes {
		return nil, errors.New("unbalanced quotes")
	}
	return append(out, s[start:]), nil
}

// dnAttr returns the value of attribute attr (e.g. "CN") in a
// comma separated distinguished name like "C=UA,O=myGaru,CN=abc".
func dnAttr(dn, attr string) string {
	for _, rdn := range strings.Split(dn, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(rdn), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), attr) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func unixField(fields map[string]string, key string) (time.Time, error) {
	sec, err := strconv.ParseInt(fields[key], 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid %s %q", key, fields[key])
	}
	return time.Unix(sec, 0), nil
}
