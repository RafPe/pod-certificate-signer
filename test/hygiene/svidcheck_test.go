package hygiene

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The go-spiffe consumer of the e2e suite lives in its own module,
// test/svidcheck (ADR-0010). go-spiffe must not enter the module of the
// signer: its requirements would raise module versions that the signer binary
// links, such as google.golang.org/grpc.
func TestGoSPIFFEStaysOutOfTheSignerModule(t *testing.T) {
	root := repoRoot(t)
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	if strings.Contains(string(data), "github.com/spiffe/go-spiffe") {
		t.Error("go.mod requires github.com/spiffe/go-spiffe; keep it in test/svidcheck/go.mod")
	}
	cmd := exec.Command("go", "list", "-deps", "./cmd/podcertificate-signer")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	if strings.Contains(string(out), "github.com/spiffe/go-spiffe") {
		t.Error("the signer binary imports a go-spiffe package")
	}
}
