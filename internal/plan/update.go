package plan

import (
	"strings"

	"github.com/ldgnu/qwerty-posture/internal/env"
	"github.com/ldgnu/qwerty-posture/internal/model"
)

const defaultNote = "Sugerencia: qwerty-posture no ejecuta ninguno de estos comandos."

// Build arma el plan de actualización (sólo sugerencias, nunca ejecuta nada).
func Build(distro env.Distro, glsaIDs []string, aptPackages []model.UpdatePackage) model.UpdatePlan {
	switch distro {
	case env.DistroGentoo:
		glsaCommands := make([]string, 0, len(glsaIDs))
		for _, id := range glsaIDs {
			glsaCommands = append(glsaCommands, "sudo glsa-check --fix "+id)
		}
		return model.UpdatePlan{
			Manager:           "emerge",
			SuggestedCommands: []string{"sudo emerge --sync", "sudo emerge --update --deep --newuse @world"},
			Packages:          []model.UpdatePackage{},
			GLSACommands:      glsaCommands,
			RebootRequired:    false,
			Note:              defaultNote,
		}
	case env.DistroDebian, env.DistroUbuntu:
		pkgs := append([]model.UpdatePackage{}, aptPackages...)
		if pkgs == nil {
			pkgs = []model.UpdatePackage{}
		}
		commands := []string{"sudo apt update", "sudo apt upgrade"}
		reboot := false
		kernel := false
		for _, p := range pkgs {
			name := strings.ToLower(p.Name)
			if strings.HasPrefix(name, "linux-image") {
				kernel = true
				reboot = true
			}
		}
		note := defaultNote
		if kernel {
			commands = append(commands, "sudo apt full-upgrade")
			note = defaultNote + " Hay kernel nuevo: usar full-upgrade como alternativa y reiniciar."
		}
		return model.UpdatePlan{
			Manager:           "apt",
			SuggestedCommands: commands,
			Packages:          pkgs,
			GLSACommands:      []string{},
			RebootRequired:    reboot,
			Note:              note,
		}
	default:
		return model.UpdatePlan{
			Manager:           "unknown",
			SuggestedCommands: []string{},
			Packages:          []model.UpdatePackage{},
			GLSACommands:      []string{},
			RebootRequired:    false,
			Note:              defaultNote,
		}
	}
}
