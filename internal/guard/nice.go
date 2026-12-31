package guard

import "syscall"

// SetNice baja la prioridad del proceso actual (nice 19).
func SetNice(prio int) error {
	return syscall.Setpriority(syscall.PRIO_PROCESS, 0, prio)
}

func SetNice19() error {
	return SetNice(19)
}
