package scan

import "testing"

func TestCompareVersions_ParityWithPython(t *testing.T) {
	cases := []struct {
		v1, v2 string
		want   int
	}{
		{"1.0.0", "1.0.1", -1},
		{"2.0.0-beta", "2.0.0", -1},
		{"2.0.0-beta9", "2.0.0-beta10", -1},
		{"2.14.1", "2.13.0", 1},
		{"1.2", "1.2.0", 0},
		{"1.0.0-rc1", "1.0.0-beta2", 1},
		{"1.0.0", "1.0.0", 0},
		{"*", "9.9.9", 0},
	}
	for _, tc := range cases {
		got, err := CompareVersions(tc.v1, tc.v2)
		if err != nil {
			t.Fatalf("CompareVersions(%q, %q) error: %v", tc.v1, tc.v2, err)
		}
		if got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tc.v1, tc.v2, got, tc.want)
		}
	}
	if _, err := CompareVersions("", "1.0"); err == nil {
		t.Error("CompareVersions 空版本应报错")
	}
}

func TestVersionRangeContains_ParityWithPython(t *testing.T) {
	specs := []struct {
		spec string
		want map[string]bool
	}{
		{
			"[2.0.0,2.3.2)||[2.4.0,2.12.3)||[2.13.0,2.13.2)",
			map[string]bool{
				"2.14.1": false, "2.12.3": false, "2.13.2": false, "2.0.0": true,
				"1.0": false, "2.0.0-beta": true, "0.9.9": false, "3.0": false,
			},
		},
		{
			"[0,2.8.2)",
			map[string]bool{
				"2.14.1": false, "2.12.3": false, "2.13.2": false, "2.0.0": true,
				"1.0": true, "2.0.0-beta": true, "0.9.9": true, "3.0": false,
			},
		},
		{
			"*",
			map[string]bool{
				"2.14.1": true, "2.12.3": true, "2.13.2": true, "2.0.0": true,
				"1.0": true, "2.0.0-beta": true, "0.9.9": true, "3.0": true,
			},
		},
		{
			"[1.0]",
			map[string]bool{
				"2.14.1": false, "2.12.3": false, "2.13.2": false, "2.0.0": false,
				"1.0": true, "2.0.0-beta": false, "0.9.9": false, "3.0": false,
			},
		},
		{
			"(*,2.0)",
			map[string]bool{
				"2.14.1": false, "2.12.3": false, "2.13.2": false, "2.0.0": false,
				"1.0": true, "2.0.0-beta": true, "0.9.9": true, "3.0": false,
			},
		},
		{
			"[*,2.0]",
			map[string]bool{
				"2.14.1": false, "2.12.3": false, "2.13.2": false, "2.0.0": true,
				"1.0": true, "2.0.0-beta": true, "0.9.9": true, "3.0": false,
			},
		},
		{
			"(1.0,*)",
			map[string]bool{
				"2.14.1": true, "2.12.3": true, "2.13.2": true, "2.0.0": true,
				"1.0": false, "2.0.0-beta": true, "0.9.9": false, "3.0": true,
			},
		},
	}
	for _, sp := range specs {
		vr, err := ParseVersionRange(sp.spec)
		if err != nil {
			t.Fatalf("ParseVersionRange(%q) error: %v", sp.spec, err)
		}
		for ver, want := range sp.want {
			if got := vr.Contains(ver); got != want {
				t.Errorf("range %q contains %q = %v, want %v", sp.spec, ver, got, want)
			}
		}
	}
}

func TestParseVersionRange_InvalidSpecs(t *testing.T) {
	for _, spec := range []string{"", "   ", "1.0.0", "[1.0,2.0", "[1.0,2.0)||"} {
		if _, err := ParseVersionRange(spec); err == nil {
			t.Errorf("ParseVersionRange(%q) 应返回错误", spec)
		}
	}
	if vr, err := ParseVersionRange("[1.0,2.0)"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	} else if vr.Contains("") {
		t.Error("空版本不应命中任何区间")
	}
}
