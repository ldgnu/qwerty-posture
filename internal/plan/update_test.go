package plan_test

import (
	"strings"
	"testing"

	"github.com/ldgnu/qwerty-posture/internal/env"
	"github.com/ldgnu/qwerty-posture/internal/model"
	"github.com/ldgnu/qwerty-posture/internal/plan"
)

func TestBuildGentooPlan(t *testing.T) {
	p := plan.Build(env.DistroGentoo, []string{"GLSA-202401-01", "GLSA-202402-02"}, nil)
	if p.Manager != "emerge" {
		t.Fatalf("manager=%q", p.Manager)
	}
	if len(p.SuggestedCommands) != 2 || p.SuggestedCommands[0] != "sudo emerge --sync" {
		t.Fatalf("comandos=%v", p.SuggestedCommands)
	}
	if len(p.GLSACommands) != 2 || !strings.Contains(p.GLSACommands[0], "glsa-check --fix GLSA-202401-01") {
		t.Fatalf("glsa commands=%v", p.GLSACommands)
	}
	if !strings.Contains(p.Note, "no ejecuta") {
		t.Fatalf("note=%q", p.Note)
	}
	if p.Packages == nil || len(p.Packages) != 0 {
		t.Fatalf("packages gentoo=%v", p.Packages)
	}
	noGlsa := plan.Build(env.DistroGentoo, nil, nil)
	if len(noGlsa.GLSACommands) != 0 || len(noGlsa.SuggestedCommands) != 2 {
		t.Fatalf("plan sin glsa=%+v", noGlsa)
	}
}

func TestBuildDebianPlan(t *testing.T) {
	pkgs := []model.UpdatePackage{
		{Name: "firefox", Current: "128.1", Available: "128.2", Security: true},
		{Name: "foo", Current: "1.9", Available: "2.0", Security: false},
	}
	p := plan.Build(env.DistroDebian, nil, pkgs)
	if p.Manager != "apt" || len(p.Packages) != 2 {
		t.Fatalf("plan apt=%+v", p)
	}
	if p.SuggestedCommands[0] != "sudo apt update" || p.SuggestedCommands[1] != "sudo apt upgrade" {
		t.Fatalf("comandos=%v", p.SuggestedCommands)
	}
	if p.RebootRequired || len(p.SuggestedCommands) != 2 {
		t.Fatalf("sin kernel no debía requerir reboot/full-upgrade: %+v", p)
	}
	// kernel nuevo => reboot + full-upgrade + nota
	p2 := plan.Build(env.DistroDebian, nil, append(pkgs, model.UpdatePackage{Name: "linux-image-amd64", Current: "6.1", Available: "6.2"}))
	if !p2.RebootRequired {
		t.Fatal("kernel nuevo debía marcar reboot_required")
	}
	foundFull := false
	for _, c := range p2.SuggestedCommands {
		if strings.Contains(c, "full-upgrade") {
			foundFull = true
		}
	}
	if !foundFull || !strings.Contains(p2.Note, "kernel") {
		t.Fatalf("esperaba full-upgrade y nota de kernel: %+v", p2)
	}
	// nunca llama comandos: sólo estructura; verificamos que no hay más efectos.
	unknown := plan.Build(env.DistroUnknown, nil, pkgs)
	if unknown.Manager != "unknown" || len(unknown.SuggestedCommands) != 0 {
		t.Fatalf("distro unknown=%+v", unknown)
	}
}
