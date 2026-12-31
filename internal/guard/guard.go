package guard

import "time"

// Config reúne los plazos y opciones de recursos del escáner.
type Config struct {
	Phase1Timeout time.Duration
	Phase2Timeout time.Duration
	Phase3Timeout time.Duration
	EqueryTimeout time.Duration
	NoNice        bool
}

const MaxEqueryTimeout = 120 * time.Second

func DefaultConfig() Config {
	return Config{
		Phase1Timeout: 45 * time.Second,
		Phase2Timeout: 45 * time.Second,
		Phase3Timeout: 10 * time.Second,
		EqueryTimeout: 30 * time.Second,
	}
}

// Merge aplica overrides no nulos/positivos de flags sobre los defaults.
func Merge(base Config, phaseTimeout, equeryTimeout *time.Duration, noNice bool) Config {
	if base.Phase1Timeout == 0 {
		base = DefaultConfig()
	}
	if phaseTimeout != nil {
		base.Phase1Timeout = *phaseTimeout
		base.Phase2Timeout = *phaseTimeout
	}
	if equeryTimeout != nil && *equeryTimeout > 0 {
		if *equeryTimeout > MaxEqueryTimeout {
			base.EqueryTimeout = MaxEqueryTimeout
		} else {
			base.EqueryTimeout = *equeryTimeout
		}
	}
	base.NoNice = noNice
	return base
}
