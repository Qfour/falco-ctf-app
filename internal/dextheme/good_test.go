package dextheme

// The good set: a theme every V1 rule accepts. The planted cases
// (planted_test.go) are this set with one defect each. It is test data, not the
// theme: charts/dex-theme (T3b) has its own files and wording (D9).

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"unicode/utf8"

	"github.com/Qfour/falco-ctf-app/internal/identity"
)

const goodHeader = `<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<meta name="referrer" content="no-referrer">
<meta name="falco-ctf-dex-theme" content="1">
<title>Falco CTF</title>
<link rel="stylesheet" href="{{ url .ReqPath "theme/tokens.css" }}">
<link rel="stylesheet" href="{{ url .ReqPath "theme/dex.css" }}">
<link rel="icon" href="{{ url .ReqPath "theme/favicon.png" }}">
</head>
<body class="dx-body">
<main class="dx-main">
`

const goodFooter = `</main>
</body>
</html>
`

const footerCall = `{{ template "footer.html" . }}`

const goodPassword = `{{ template "header.html" . }}
<h1 class="dx-title">Falco CTF にログイン</h1>
<form method="post" action="{{ .PostURL }}">
<label for="login">メールアドレス</label>
<input id="login" name="login" type="text" value="{{ .Username }}" placeholder="{{ extra "loginHint" }}" required autofocus>
<label for="password">パスワード</label>
<input id="password" name="password" type="password" required>
{{ if .Invalid }}<p class="dx-error">メールアドレスまたはパスワードが違います。</p>{{ end }}
<button type="submit" class="dx-btn">ログイン</button>
</form>
{{ if .BackLink }}<p><a href="{{ .BackLink }}">別の方法でログイン</a></p>{{ end }}
<p><a href="{{ extra "appTopURL" }}">イベントの概要へ</a></p>
` + footerCall

const goodLogin = `{{ template "header.html" . }}
<h1 class="dx-title">ログインの方法を選んでください</h1>
<ul>{{ range $c := .Connectors }}<li><a href="{{ $c.URL }}">{{ $c.Name }}</a></li>{{ end }}</ul>
` + footerCall

const goodError = `{{ template "header.html" . }}
<h1 class="dx-title">ログインを続けられませんでした</h1>
<p>ログインを続けられませんでした。もう一度ログインしてください。</p>
<p><a href="{{ extra "appLoginURL" }}">もう一度ログイン</a></p>
` + footerCall

const goodApproval = `{{ template "header.html" . }}
<h1 class="dx-title">アクセスの許可</h1>
<p>{{ .Client }} が次の情報を求めています。</p>
<ul>{{ range .Scopes }}<li>{{ . }}</li>{{ end }}</ul>
<form method="post"><input type="hidden" name="req" value="{{ .AuthReqID }}"><input type="hidden" name="approval" value="approve"><button type="submit" class="dx-btn">許可する</button></form>
<form method="post"><input type="hidden" name="req" value="{{ .AuthReqID }}"><input type="hidden" name="approval" value="rejected"><button type="submit" class="dx-btn">取り消す</button></form>
` + footerCall

const goodOOB = `{{ template "header.html" . }}
<h1 class="dx-title">ログインしました</h1>
<p>次のコードをアプリケーションに貼り付けてください。</p>
<input type="text" class="dx-input" value="{{ .Code }}" readonly>
` + footerCall

const goodDevice = `{{ template "header.html" . }}
<h1 class="dx-title">ユーザーコードの入力</h1>
<form method="post" action="{{ .PostURL }}">
<input id="user_code" name="user_code" type="text" value="{{ .UserCode }}" placeholder="XXXX-XXXX" autocomplete="off" required>
{{ if .Invalid }}<p class="dx-error">ユーザーコードが違うか、期限が切れています。</p>{{ end }}
<button type="submit" class="dx-btn">送信</button>
</form>
` + footerCall

const goodDeviceSuccess = `{{ template "header.html" . }}
<h1 class="dx-title">ログインしました</h1>
<p>{{ .ClientName }} のログインが済みました。端末に戻ってください。</p>
` + footerCall

const goodTokensCSS = ":root {\n  --dx-ink: #1d2330;\n}\n"

const goodPNG = "\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR"

func goodFiles() map[string]string {
	f := map[string]string{}
	f["templates/header.html"] = goodHeader
	f["templates/footer.html"] = goodFooter
	f["templates/password.html"] = goodPassword
	f["templates/login.html"] = goodLogin
	f["templates/error.html"] = goodError
	f["templates/approval.html"] = goodApproval
	f["templates/oob.html"] = goodOOB
	f["templates/device.html"] = goodDevice
	f["templates/device_success.html"] = goodDeviceSuccess
	f["themes/light/tokens.css"] = goodTokensCSS
	f["themes/light/dex.css"] = "@font-face { font-family: dx; src: url(font.woff2); }\n.dx-body { color: var(--dx-ink); }\n"
	f["themes/light/favicon.png"] = goodPNG
	f["themes/light/font.woff2"] = "wOF2\x00\x01\x00\x00"
	f["robots.txt"] = "User-agent: *\nDisallow: /\n"
	return f
}

func keyOf(p string) string {
	return strings.ReplaceAll(p, "/", "__")
}

// themeInput is files as checkTheme reads them, with the annotations a correct
// chart would carry for them (the key -> path table and sha256 follow the files).
func themeInput(files map[string]string) input {
	m := fstest.MapFS{}
	b := map[string][]byte{}
	var a annotations
	a.paths = map[string]string{}
	for p, s := range files {
		m[p] = &fstest.MapFile{Data: []byte(s)}
		b[p] = []byte(s)
		a.paths[keyOf(p)] = p
	}
	a.sha256 = contentSHA256(b)
	a.chart = "0.24.0"
	a.tag = "v2.44.0"
	a.digest = "sha256:" + strings.Repeat("0123456789abcdef", 4)
	a.csp = slices.Clone(cspParts)
	a.extra = []string{"appTopURL", "appLoginURL", "loginHint"}
	a.contract = 1
	return input{m, a, map[string][]byte{"themes/light/tokens.css": []byte(goodTokensCSS)}, dexVersions}
}

func TestADR0061_V1_GoodSetIsClean(t *testing.T) {
	r := checkTheme(themeInput(goodFiles()))
	for _, v := range r.list {
		t.Errorf("%s %s: %s", v.rule, v.file, v.detail)
	}
	// What the checks extracted is not empty: 14 files, the 9 templates parsed, at
	// least one rendering of each of the 7 pages, the forms of password, approval
	// and device, URLs, field references and the 3 extra keys.
	st := r.st
	if st.files != 14 || st.templates != 9 || st.pages < 7 || st.forms < 4 || st.urls == 0 || st.refs == 0 || st.extras != 3 {
		t.Fatalf("the checks read too little: %+v", st)
	}
}

// loginHintLocalPart is the contract table's constant (ADR-0061 addendum 1 (3)):
// the local-part of the only loginHint value platform's selftest accepts. That
// selftest holds the same literal; a PR that changes it changes both repos.
const loginHintLocalPart = "user<番号>"

func TestADR0061_Addendum1_3_LoginHintConstantIsNotASeat(t *testing.T) {
	want := []rune{'u', 's', 'e', 'r', '<', '番', '号', '>'}
	if got := []rune(loginHintLocalPart); !slices.Equal(got, want) || utf8.RuneCountInString(loginHintLocalPart) != 8 {
		t.Fatalf("the constant is %q, want the 8 characters %q", loginHintLocalPart, string(want))
	}
	if identity.ValidSeat(loginHintLocalPart) || regexp.MustCompile(identity.SeatPattern).MatchString(loginHintLocalPart) {
		t.Fatalf("%q is a seat (identity.SeatPattern %s): the hint would name a real seat", loginHintLocalPart, identity.SeatPattern)
	}
	// The check can say yes: a seat-shaped neighbour is a seat.
	if !identity.ValidSeat("user01") {
		t.Fatal("identity.ValidSeat rejects user01: the comparison above proves nothing")
	}
}
