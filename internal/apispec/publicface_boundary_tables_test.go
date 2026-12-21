package apispec

// The closed tables of the public mode's boundary (ADR-0059 D1, V3 (a)(b);
// 追補 1 (2)(4)(5)). publicface_boundary_test.go judges with them. They are in a
// file of their own so that adding a row is a one-file diff; adding a row to an
// allowlist needs security-engineer R1. The initial values are the direct
// imports and identifiers of the seven allowlisted packages at S4b-1a.

// publicFaceModuleAllowlist (D1 + 追補 1 (2)): the only module packages the
// closure may hold, matched by exact import path (specparity and ingressparity
// are not internal/apispec).
var publicFaceModuleAllowlist = []string{
	pfModule + "internal/apispec",
	pfModule + "internal/scoreboard/assets",
	pfModule + "internal/scoreboard/avatar",
	pfModule + "internal/scoreboard/httpx",
	pfModule + "internal/scoreboard/publicface",
	pfModule + "internal/scoreboard/ratelimit",
	pfModule + "internal/serverutil",
}

// publicFaceStdlibImports (b-1): the standard-library packages a module package
// of the closure may import directly.
var publicFaceStdlibImports = []string{
	"bytes", "container/list", "context", "crypto/sha256", "embed",
	"encoding/hex", "encoding/json", "encoding/xml", "errors", "fmt",
	"hash/fnv", "io", "log/slog", "math", "mime", "net", "net/http", "os",
	"os/signal", "path", "regexp", "sort", "strconv", "strings", "sync",
	"syscall", "time",
	// Pure in-memory computation: the asset registry's SRI value for a
	// stylesheet (sha384, base64). ADR-0059 D7 / V15, S5a.
	"crypto/sha512", "encoding/base64",
	// The public page's go:embed template (ADR-0059 D1, 追補 3 (11), S6b-2). Its
	// one function is ParseFS on an embed.FS; ParseFiles and ParseGlob open
	// files and are red as publicFaceBannedSelectors.
	"html/template",
}

// publicFaceThirdPartyImports (b-1): the third-party packages a module package
// of the closure may import directly (ratelimit's metrics).
var publicFaceThirdPartyImports = []string{
	"github.com/prometheus/client_golang/prometheus",
	"github.com/prometheus/client_golang/prometheus/promauto",
}

// publicFaceNeverImport (b-1, D1): never a row of the two tables above (a path or
// anything under it). The closure-wide part (D1: go list -deps) is
// publicFaceClosureDenied.
var publicFaceNeverImport = []string{
	"os/exec", "io/ioutil", "path/filepath", "os/user", "plugin",
	"unsafe", "C",
	"net/http/pprof", "net/http/cgi", "database/sql",
	"crypto/tls", "crypto/x509",
	"archive", "debug", "go",
	"log/syslog", "mime/multipart",
	"runtime/pprof", "runtime/trace", "testing", "golang.org/x/sys",
	"modernc.org/sqlite", "k8s.io",
}

// publicFaceClosureDenied (D1): not anywhere in `go list -deps` of the closure,
// standard library and third-party packages included (a path or anything under it).
var publicFaceClosureDenied = []string{
	"database/sql", "os/exec", "plugin", "modernc.org/sqlite", "k8s.io",
}

// publicFaceOSIdents (D1, b-2): the only os identifiers. Getenv and LookupEnv
// only inside internal/serverutil.
var publicFaceOSIdents = []string{"Getenv", "LookupEnv", "Exit", "Args", "Stdout", "Stderr"}

// publicFaceSyscallIdents (b-2): serverutil's shutdown signals.
var publicFaceSyscallIdents = []string{"SIGINT", "SIGTERM"}

// publicFaceNetIdents (b-2): httpx.go:23 and ratelimit.go:217,226.
var publicFaceNetIdents = []string{"ParseIP", "SplitHostPort"}

// publicFaceNetNever (b-2): a net identifier containing one of these, or named
// Resolve*Addr, *TCP or *UDP, is never a row of publicFaceNetIdents.
var publicFaceNetNever = []string{"Dial", "Listen", "Unix", "File"}

// publicFaceBannedSelectors (b-3): red whatever the receiver.
var publicFaceBannedSelectors = []string{
	"ParseFiles", "ParseGlob",
	"ListenAndServeTLS", "ServeTLS",
	"ParseMultipartForm", "FormFile", "FormValue", "PostFormValue", "MultipartReader", "ReadForm",
	"LoadLocation",
}

// publicFaceBannedHTTP (D1 + b-3): net/http identifiers that serve files.
var publicFaceBannedHTTP = []string{
	"Dir", "FS", "ServeFile", "FileServer", "ServeFileFS", "FileServerFS",
	"NewFileTransport", "NewFileTransportFS",
}

// publicFaceBannedFS (追補 1 (4)): io/fs package functions. Methods of a value
// (embed.FS.ReadFile) are not judged.
var publicFaceBannedFS = []string{"ReadFile", "ReadDir", "Stat", "Sub", "Glob", "WalkDir"}

// publicFaceEnvKeys (5): the literal keys of serverutil.Env / EnvInt. From S6a
// the closure's keys equal this set: no key outside it, and each of it read.
var publicFaceEnvKeys = []string{"LISTEN_ADDR", "PUBLIC_EVENT_STARTS_AT", "PUBLIC_EVENT_ENDS_AT"}

// publicFaceNonGoSources (b-5): files go build compiles or links that the AST
// check cannot read (cgo, assembly, SWIG, .syso), compared in lower case.
var publicFaceNonGoSources = []string{
	".c", ".cc", ".cpp", ".cxx", ".m", ".h", ".hh", ".hpp", ".hxx",
	".f", ".for", ".f90", ".s", ".sx", ".swig", ".swigcxx", ".syso",
}
