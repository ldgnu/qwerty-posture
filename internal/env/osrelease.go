package env

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"
)

type OSRelease struct {
	ID              string
	IDLike          []string
	VersionID       string
	VersionCodename string
	PrettyName      string
	Raw             map[string]string
}

// ParsedDistro clasifica la distro para el routing de fase 2.
type Distro string

const (
	DistroGentoo  Distro = "gentoo"
	DistroDebian  Distro = "debian"
	DistroUbuntu  Distro = "ubuntu"
	DistroUnknown Distro = "unknown"
)

func (o OSRelease) Distro() Distro {
	id := strings.ToLower(strings.TrimSpace(o.ID))
	switch id {
	case "gentoo":
		return DistroGentoo
	case "debian":
		return DistroDebian
	case "ubuntu":
		return DistroUbuntu
	}
	for _, like := range o.IDLike {
		l := strings.ToLower(like)
		if l == "gentoo" {
			return DistroGentoo
		}
		if l == "debian" {
			return DistroDebian
		}
		if l == "ubuntu" {
			return DistroUbuntu
		}
	}
	return DistroUnknown
}

func (d Distro) Family() string {
	switch d {
	case DistroGentoo:
		return "gentoo"
	case DistroDebian, DistroUbuntu:
		return "debian"
	default:
		return "unknown"
	}
}

// ParseOSRelease parsea el formato KEY=VALUE de /etc/os-release.
func ParseOSRelease(data []byte) OSRelease {
	o := OSRelease{Raw: map[string]string{}}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		v = unquoteOSRelease(v)
		o.Raw[k] = v
	}
	o.ID = o.Raw["ID"]
	o.VersionID = o.Raw["VERSION_ID"]
	o.VersionCodename = o.Raw["VERSION_CODENAME"]
	o.PrettyName = o.Raw["PRETTY_NAME"]
	if like := o.Raw["ID_LIKE"]; like != "" {
		for _, part := range strings.Fields(like) {
			o.IDLike = append(o.IDLike, strings.Trim(part, "\"'"))
		}
	}
	return o
}

func unquoteOSRelease(v string) string {
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		q := v[0]
		v = v[1 : len(v)-1]
		if q == '"' {
			v = strings.ReplaceAll(v, `\"`, `"`)
			v = strings.ReplaceAll(v, `\\`, `\`)
			v = strings.ReplaceAll(v, `\$`, `$`)
			v = strings.ReplaceAll(v, "`", "`")
		}
	}
	return v
}

// DebianSuiteForVersion mapea VERSION_ID de Debian a codename cuando falta VERSION_CODENAME.
func DebianSuiteForVersion(versionID string) (string, error) {
	switch strings.Split(strings.TrimSpace(versionID), ".")[0] {
	case "11":
		return "bullseye", nil
	case "12":
		return "bookworm", nil
	case "13":
		return "trixie", nil
	case "14":
		return "forky", nil
	}
	return "", fmt.Errorf("sin mapeo de suite para Debian %q", versionID)
}
