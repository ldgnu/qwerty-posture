package env

import (
	"testing"
)

func TestParseOSRelease(t *testing.T) {
	cases := []struct {
		name    string
		data    string
		distro  Distro
		family  string
		version string
		codename string
	}{
		{"gentoo", "ID=gentoo\nVERSION_ID=\"2.17\"\n", DistroGentoo, "gentoo", "2.17", ""},
		{"debian13", "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n", DistroDebian, "debian", "13", "trixie"},
		{"ubuntu", "ID=ubuntu\nID_LIKE=debian\nVERSION_CODENAME=noble\n", DistroUbuntu, "debian", "", "noble"},
		{"quotes-escapes", "ID=\"gentoo\"\nPRETTY_NAME=\"Gentoo \\\"Linux\\\"\"\n", DistroGentoo, "gentoo", "", ""},
		{"ubuntu-like", "ID=derivative\nID_LIKE=\"ubuntu debian\"\n", DistroUbuntu, "debian", "", ""},
		{"debian-like", "ID=derivative\nID_LIKE=debian\n", DistroDebian, "debian", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := ParseOSRelease([]byte(tc.data))
			if got := o.Distro(); got != tc.distro {
				t.Fatalf("distro=%q want %q", got, tc.distro)
			}
			if got := o.Distro().Family(); got != tc.family {
				t.Fatalf("family=%q want %q", got, tc.family)
			}
			if o.VersionID != tc.version {
				t.Fatalf("version=%q want %q", o.VersionID, tc.version)
			}
			if o.VersionCodename != tc.codename {
				t.Fatalf("codename=%q want %q", o.VersionCodename, tc.codename)
			}
		})
	}
	empty := ParseOSRelease(nil)
	if empty.Distro() != DistroUnknown {
		t.Fatalf("vacío debería ser unknown, fue %q", empty.Distro())
	}
}

func TestDebianSuiteForVersion(t *testing.T) {
	for in, want := range map[string]string{"13": "trixie", "12.5": "bookworm", "11": "bullseye"} {
		got, err := DebianSuiteForVersion(in)
		if err != nil || got != want {
			t.Fatalf("suite %q => %q,%v want %q", in, got, err, want)
		}
	}
	if _, err := DebianSuiteForVersion("99"); err == nil {
		t.Fatal("esperaba error para versión desconocida")
	}
}

func TestRootFSJoinAndGlob(t *testing.T) {
	rf := NewRootFS("/tmp/root")
	if got := rf.Join("/etc/passwd"); got != "/tmp/root/etc/passwd" {
		t.Fatalf("join=%q", got)
	}
	if got := rf.Join("/../../etc/passwd"); got != "/tmp/root/etc/passwd" {
		t.Fatalf("join traversal=%q", got)
	}
	if got := rf.Logical("/tmp/root/etc/passwd"); got != "/etc/passwd" {
		t.Fatalf("logical=%q", got)
	}
	rootOne := NewRootFS("/")
	if got := rootOne.Join("/etc/passwd"); got != "/etc/passwd" {
		t.Fatalf("join root=%q", got)
	}
}
