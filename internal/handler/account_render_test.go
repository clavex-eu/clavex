package handler

import (
	"bytes"
	"testing"
)

func TestAccountSecurityRendersWithAndWithoutPasskeys(t *testing.T) {
	for _, keys := range [][]PasskeyDevice{nil, {{MDSLabel: "Lab Device"}}} {
		var rendered bytes.Buffer
		if err := accountSecurityTmpl.ExecuteTemplate(&rendered, "base", accountData{OrgSlug: "lab", ActiveTab: "security", WebAuthnEnabled: true, Passkeys: keys}); err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(rendered.Bytes(), []byte("hybrid-enroll-btn")) || bytes.Contains(rendered.Bytes(), []byte("Lab Device")) != (len(keys) > 0) {
			t.Fatal("incorrect passkey section")
		}
	}
}
