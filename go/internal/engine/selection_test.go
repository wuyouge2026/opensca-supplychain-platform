package engine

import (
	"reflect"
	"strings"
	"testing"
)

func TestNormalize_NilMeansAll(t *testing.T) {
	got, err := Normalize(nil)
	if err != nil || got != nil {
		t.Fatalf("Normalize(nil) = %v, %v; want nil, nil", got, err)
	}
}

func TestNormalize_TrimsSplitsDedupes(t *testing.T) {
	got, err := Normalize([]string{"trivy,semgrep", " semgrep ", "zizmor", ""})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"trivy", "semgrep", "zizmor"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestNormalize_RejectsEmptyAndUnknown(t *testing.T) {
	if _, err := Normalize([]string{}); err == nil || !strings.Contains(err.Error(), "不能为空") {
		t.Fatalf("empty list err = %v, want 不能为空", err)
	}
	if _, err := Normalize([]string{"trivy", "nope"}); err == nil || !strings.Contains(err.Error(), "未知的扫描引擎") || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("unknown err = %v, want 未知的扫描引擎 + nope", err)
	}
}

func TestSelectableListMatchesContract(t *testing.T) {
	want := []string{"trivy", "semgrep", "depreach", "osvscanner", "dast", "provenance", "code_clone", "zizmor"}
	if !reflect.DeepEqual(SelectableEngines, want) {
		t.Fatalf("SelectableEngines = %v, want %v", SelectableEngines, want)
	}
}
