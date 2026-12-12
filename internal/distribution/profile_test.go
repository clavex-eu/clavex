package distribution

import "testing"

func TestClosedHistoricalProfiles(t *testing.T) {
	if Public {
		if !AutoTenantKeys || TenantProtocolKeys || !RequireExplicitSPIFFEScopes {
			t.Fatal("public historical custody/registration profile changed")
		}
	} else {
		if AutoTenantKeys || !TenantProtocolKeys || RequireExplicitSPIFFEScopes {
			t.Fatal("private historical custody/registration profile changed")
		}
	}
}
