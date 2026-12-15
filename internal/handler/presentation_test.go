package handler

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func TestLoginPresentation(t *testing.T) {
	fields := presentation{"CompanyName": "A & B", "LogoURL": "https://assets.example/logo.png", "PrimaryColor": "#abcd00", "WelcomeTitle": "<b>Welcome</b>"}
	fragment, err := fields.render(`<section lang="it" style="color:{{.PrimaryColor}}"><img src="{{ .LogoURL }}" alt="{{.CompanyName}}"><p>{{.WelcomeTitle}}</p></section>`)
	require.NoError(t, err)
	require.Contains(t, string(fragment), "&lt;b&gt;Welcome&lt;/b&gt;")
	require.Contains(t, string(fragment), "A &amp; B")
	for _, source := range []string{"<form></form>", "<script></script>", "<style></style>", "<a>link</a>", "<img src='/other'>", "<span onclick=''></span>", "{{.Email}}", "{{.LoginSessionID}}", "{{printf .CompanyName}}", "{{.CompanyName | js}}", "<b>", "</section>", "<div style='position:fixed'></div>", "<section class='fixed'></section>", "<svg></svg>"} {
		_, e := fields.render(source)
		require.Error(t, e, source)
	}
}
