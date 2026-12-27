package dextheme

// The tables of each dex version a theme may be checked with (ADR-0061 D8 (2),
// V1 (c)(d)(j)). A version is the dex chart version and the image tag together.
// The first line of a table, source, is the dex tag and commit its rows were
// copied from: the data from server/templates.go (the anonymous struct of each
// render method; opt marks a value dex may leave empty), the forms from
// web/templates/*.html. A form is written as checkPage reads it from a rendered
// page: a value dexfield-X is the expression {{ .X }}. Adding a version is D8's
// procedure (both repos, R1).

type dexField struct {
	name string
	kind fieldKind
	opt  bool
}

type dexPage struct {
	name  string
	data  []dexField
	forms []string
}

type dexVersion struct {
	source string
	chart  string
	image  string
	pages  []dexPage
}

func (v *dexVersion) page(name string) *dexPage {
	for i := range v.pages {
		if v.pages[i].name == name {
			return &v.pages[i]
		}
	}
	return nil
}

// themeMark is the name of header.html's <meta> whose content is the contract
// version (D5 (vi), V1 (g)).
const themeMark = "falco-ctf-dex-theme"

var dexVersions = []dexVersion{{
	"dexidp/dex v2.44.0 2dce75009acfcd9df77d57f2d144aae999a4c569",
	"0.24.0",
	"v2.44.0",
	[]dexPage{
		{"approval.html", []dexField{{"User", kString, false}, {"Client", kString, false}, {"AuthReqID", kString, false}, {"Scopes", kStrings, true}, {"ReqPath", kString, false}}, []string{
			"method=post action= controls=button name= value= | input name=approval type=hidden value=approve | input name=req type=hidden value=dexfield-AuthReqID",
			"method=post action= controls=button name= value= | input name=approval type=hidden value=rejected | input name=req type=hidden value=dexfield-AuthReqID",
		}},
		{"login.html", []dexField{{"Connectors", kConnectors, true}, {"ReqPath", kString, false}}, []string{}},
		{"password.html", []dexField{{"PostURL", kString, false}, {"BackLink", kString, true}, {"Username", kString, true}, {"UsernamePrompt", kString, false}, {"Invalid", kBool, false}, {"ReqPath", kString, false}}, []string{
			"method=post action=dexfield-PostURL controls=button name= value= | input name=login type=text | input name=password type=password",
		}},
		{"oob.html", []dexField{{"Code", kString, false}, {"ReqPath", kString, false}}, []string{}},
		{"error.html", []dexField{{"ErrType", kString, false}, {"ErrMsg", kString, false}, {"ReqPath", kString, false}}, []string{}},
		{"device.html", []dexField{{"PostURL", kString, false}, {"UserCode", kString, true}, {"Invalid", kBool, false}, {"ReqPath", kString, false}}, []string{
			"method=post action=dexfield-PostURL controls=button name= value= | input name=user_code type=text",
		}},
		{"device_success.html", []dexField{{"ClientName", kString, false}, {"ReqPath", kString, false}}, []string{}},
	},
}}
