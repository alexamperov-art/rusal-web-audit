package checks

import (
	"strings"
	"testing"
)

// BUG-08: формы внутри комментариев, script, style, template и textarea — не формы входа; настоящая форма рядом находится.
func TestPasswordFormsIgnoreInertHTML(t *testing.T) {
	const form = "<form action=\"http://x.example/login\"><input type=\"password\" name=\"p\"></form>"
	inert := map[string]string{
		"comment":          "<html><!-- " + form + " --><body>hi</body></html>",
		"comment-multi":    "<html><!--\n" + form + "\n--></html>",
		"unclosed-comment": "<html><!-- " + form,
		"script":           "<script>var s = '" + form + "';</script>",
		"script-upper":     "<SCRIPT type=\"text/x-tmpl\">" + form + "</SCRIPT>",
		"style":            "<style>/* " + form + " */</style>",
		"template":         "<template id=t>" + form + "</template>",
		"textarea":         "<textarea>" + form + "</textarea>",
	}
	for name, body := range inert {
		if got := passwordForms(body); len(got) != 0 {
			t.Errorf("%s: ложное срабатывание: %+v", name, got)
		}
	}
	// настоящая форма после неактивных фрагментов находится; граница тега (<scripted>, <template-x>) не путается
	real := "<!-- " + form + " --><script>x()</script><style>a{}</style><template><p/></template>" +
		"<scripted>" + "<form action=\"/real\"><input type=password></form>"
	got := passwordForms(real)
	if len(got) != 1 || got[0].action != "/real" {
		t.Errorf("настоящая форма: %+v", got)
	}
	if n := len(stripInert(real)); n != len(real) {
		t.Errorf("stripInert должен сохранять длину: %d != %d", n, len(real))
	}
	if strings.Contains(stripInert("<!-- a --><b>x</b>"), "a") {
		t.Error("комментарий не вырезан")
	}
}
