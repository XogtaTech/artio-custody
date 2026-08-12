package catalogprofile

import "testing"

func TestIcebergProfiles(t *testing.T) {
	for _, provider := range []string{"polaris", "unity"} {
		catalogType, props, err := Iceberg(provider, map[string]string{"warehouse": "analytics"})
		if err != nil {
			t.Fatalf("%s: %v", provider, err)
		}
		if catalogType != "rest" || props["warehouse"] != "analytics" ||
			props["pushparq.catalog-provider"] != provider {
			t.Fatalf("%s profile not normalized: type=%s props=%v", provider, catalogType, props)
		}
	}
}

func TestIcebergProfileRejectsUnsupportedProvider(t *testing.T) {
	if _, _, err := Iceberg("path", nil); err == nil {
		t.Fatal("path provider accepted for iceberg")
	}
}
