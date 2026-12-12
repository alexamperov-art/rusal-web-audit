package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTemplatesDirFlag(t *testing.T) {
	good := t.TempDir()
	tpl := `{"id":"user-ok","name":"n","severity":"info","category":"technology","description":"d","recommendation":"r","severity_rationale":"s","method":"HEAD","paths":["status"],"matchers":[{"type":"header","values":["X-App"]}]}`
	if err := os.WriteFile(filepath.Join(good, "ok.json"), []byte(tpl), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"-templates-dir", good, "-list-checks"}); code != 0 {
		t.Errorf("корректный каталог шаблонов: код %d", code)
	}
	bad := t.TempDir()
	post := `{"id":"user-post","name":"n","severity":"info","category":"technology","description":"d","recommendation":"r","severity_rationale":"s","method":"POST","paths":["login"],"matchers":[{"type":"word","values":["x"]}]}`
	if err := os.WriteFile(filepath.Join(bad, "post.json"), []byte(post), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"-templates-dir", bad, "-list-checks"}); code != 2 {
		t.Errorf("POST-шаблон: ожидали код 2, получили %d", code)
	}
	if code := run([]string{"-templates-dir", filepath.Join(bad, "missing"), "-url", "http://127.0.0.1:1"}); code != 2 {
		t.Errorf("несуществующий каталог: ожидали код 2, получили %d", code)
	}
}
