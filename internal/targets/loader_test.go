package targets

import (
	"os"
	"path/filepath"
	"testing"

	"rusal-web-audit/internal/model"
)

func writeTmp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

var urlOnly = model.PortFilter{Mode: model.PortModeURLOnly}

func TestLoadTXT(t *testing.T) {
	p := writeTmp(t, "t.txt", "\ufeff# комментарий\nhttp://a.example.com\n\n  https://b.example.com:8443/app  \nhttp://A.example.com/\nftp://bad.example.com\nnot a url\n# конец\n")
	got, errs, err := LoadFromFile(p, urlOnly)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("ожидали 2 цели (дубль удалён), получили %d: %+v", len(got), got)
	}
	if got[0].NormalizedURL != "http://a.example.com/" || got[1].NormalizedURL != "https://b.example.com:8443/app" {
		t.Errorf("неверная нормализация: %+v", got)
	}
	if len(errs) != 2 {
		t.Fatalf("ожидали 2 ошибки, получили %d: %v", len(errs), errs)
	}
	if errs[0].Line != 6 || errs[1].Line != 7 {
		t.Errorf("неверные номера строк: %+v", errs)
	}
}

func TestLoadCSVWithHeader(t *testing.T) {
	p := writeTmp(t, "t.csv", "name,URL,owner\nA,http://a.example.com,x\nB,https://b.example.com,y\nC,http://a.example.com/,z\nD,,q\nE,ftp://x,w\n")
	got, errs, err := LoadFromFile(p, urlOnly)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(errs) != 1 {
		t.Fatalf("цели=%d ошибки=%d (%v)", len(got), len(errs), errs)
	}
}

func TestLoadCSVFirstColumnNoHeader(t *testing.T) {
	p := writeTmp(t, "t.csv", "# список\nhttp://a.example.com,доп\nhttps://b.example.com\n")
	got, errs, err := LoadFromFile(p, urlOnly)
	if err != nil || len(errs) != 0 || len(got) != 2 {
		t.Fatalf("got=%d errs=%v err=%v", len(got), errs, err)
	}
}

func TestLoadPortFilterApplied(t *testing.T) {
	pf := model.PortFilter{Mode: model.PortModeCustom, Ports: []int{8080}, Raw: "8080"}
	p := writeTmp(t, "t.txt", "http://a.example.com\n")
	got, _, err := LoadFromFile(p, pf)
	if err != nil || len(got) != 1 {
		t.Fatal(err, got)
	}
	if len(got[0].AllowedPorts) != 2 {
		t.Errorf("AllowedPorts=%v", got[0].AllowedPorts)
	}
}

func TestLoadErrors(t *testing.T) {
	if _, _, err := LoadFromFile(filepath.Join(t.TempDir(), "nope.txt"), urlOnly); err == nil {
		t.Error("ожидали ошибку для отсутствующего файла")
	}
	p := writeTmp(t, "t.json", "{}")
	if _, _, err := LoadFromFile(p, urlOnly); err == nil {
		t.Error("ожидали ошибку для неподдерживаемого формата")
	}
	empty := writeTmp(t, "e.txt", "\n# только комментарии\n")
	got, errs, err := LoadFromFile(empty, urlOnly)
	if err != nil || len(got) != 0 || len(errs) != 0 {
		t.Errorf("пустой файл: %v %v %v", got, errs, err)
	}
}
