package server

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// specHeader is the example from the access security spec, URL-encoded.
var specHeader = url.QueryEscape(strings.Join([]string{
	`Subject="C=UA,O=myGaru,CN=83543b83-49c5-4563-a69e-433b87274a96";` +
		`Issuer="O=myGaru,CN=myGaru Signinig A2";` +
		`SerialNumber="260217162331442241";` +
		`NB="1771345411";` +
		`NA="1779121411";` +
		`SAN="83543b83-49c5-4563-a69e-433b87274a96"`,
	`Subject="C=UA,O=myGaru,CN=myGaru Signinig A2";` +
		`Issuer="O=myGaru,CN=myGaru Root R2";` +
		`SerialNumber="131428219842607194156401884842751926197389123296";` +
		`NB="1768400679";` +
		`NA="2083760679"`,
}, ","))

func TestParseProxyCertInfoSpecExample(t *testing.T) {
	info, err := parseProxyCertInfo(specHeader)
	if err != nil {
		t.Fatal(err)
	}

	if info.CommonName != "83543b83-49c5-4563-a69e-433b87274a96" {
		t.Errorf("CN = %q", info.CommonName)
	}
	if info.SAN != "83543b83-49c5-4563-a69e-433b87274a96" {
		t.Errorf("SAN = %q", info.SAN)
	}
	if info.SerialNumber.String() != "260217162331442241" {
		t.Errorf("serial = %s", info.SerialNumber)
	}
	if !info.NotBefore.Equal(time.Unix(1771345411, 0)) || !info.NotAfter.Equal(time.Unix(1779121411, 0)) {
		t.Errorf("validity = %s .. %s", info.NotBefore, info.NotAfter)
	}
}

func TestParseProxyCertInfoInvalid(t *testing.T) {
	for name, raw := range map[string]string{
		"empty":           "",
		"not url-encoded": "%zz",
		"unbalanced":      `Subject="CN=a;SerialNumber="1";NB="1";NA="2"`,
		"unquoted":        `Subject=CN=a;SerialNumber="1";NB="1";NA="2"`,
		"no CN":           `Subject="O=x";SerialNumber="1";NB="1";NA="2"`,
		"bad serial":      `Subject="CN=a";SerialNumber="x";NB="1";NA="2"`,
		"no NA":           `Subject="CN=a";SerialNumber="1";NB="1"`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseProxyCertInfo(url.QueryEscape(raw)); err == nil {
				t.Error("want error")
			}
		})
	}
}
