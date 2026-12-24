package dashboard

import (
	"strings"
	"testing"
)

// Brand assets are served by plugger itself at /brand/. A plugin page that
// links them must get them from there, not from its own proxied path.
func TestProxyLeavesBrandPathsAlone(t *testing.T) {
	in := `<link rel="stylesheet" href="/brand/style.css" onerror="this.remove()"><img src="/brand/logo.svg"><a href="/api/data">x</a>`
	out := string(rewriteHTMLAttributes([]byte(in), "/plugins/demo/ui/"))

	for _, want := range []string{`href="/brand/style.css"`, `src="/brand/logo.svg"`, `href="/plugins/demo/ui/api/data"`} {
		if !strings.Contains(out, want) {
			t.Errorf("rewritten page lacks %s:\n%s", want, out)
		}
	}
	if !strings.Contains(pluggerProxyScript, "/brand/") {
		t.Error("the injected script rewrites /brand/ requests made from JavaScript")
	}
}
