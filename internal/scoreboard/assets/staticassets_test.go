package assets

import (
	"reflect"
	"testing"
)

// TestStaticAssets_TypesAndDirsPin is the half of ADR-0028 V6's pin that
// reads this package's own tables; the logical-name pin and the served-name
// shape are TestStaticAssets_RegistryPin (registry_test.go).
func TestStaticAssets_TypesAndDirsPin(t *testing.T) {
	gotExts := map[string]bool{}
	for ext := range staticAssetTypes {
		gotExts[ext] = true
	}
	if !reflect.DeepEqual(gotExts, map[string]bool{".css": true, ".woff2": true, ".svg": true}) {
		t.Fatalf("allowed static asset extensions = %v, want exactly .css, .woff2 and .svg (D5 + ADR-0034 D9: no .js while CSP carries script-src 'self'; .svg only through the sanitizer, only under avatars/)", gotExts)
	}
	if !reflect.DeepEqual(staticAssetDirs, map[string]string{"avatars": ".svg"}) {
		t.Fatalf("static asset directories = %v, want exactly avatars -> .svg (ADR-0034 D9)", staticAssetDirs)
	}
}
