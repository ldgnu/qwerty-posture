package guard

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// DiskFreeFunc permite inyectar el cálculo de espacio libre en tests.
type DiskFreeFunc func(path string) (uint64, error)

func DiskFreeBytes(path string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

func toMiB(b uint64) uint64 { return b / (1024 * 1024) }

func CheckDiskWith(path string, needBytes uint64, fn DiskFreeFunc) error {
	if fn == nil {
		fn = DiskFreeBytes
	}
	free, err := fn(path)
	if err != nil {
		return fmt.Errorf("no pude consultar espacio libre en %s: %w", path, err)
	}
	if free < needBytes {
		return fmt.Errorf("necesito %d MiB libres en %s, hay %d MiB disponibles", toMiB(needBytes), path, toMiB(free))
	}
	return nil
}

func CheckDisk(path string, needBytes uint64) error {
	return CheckDiskWith(path, needBytes, nil)
}

// MemAvailableBytes lee MemAvailable desde un /proc/meminfo (o fixture).
func MemAvailableBytes(meminfoPath string) (uint64, error) {
	f, err := os.Open(meminfoPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "MemAvailable:") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				break
			}
			kb, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return 0, err
			}
			return kb * 1024, nil
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("MemAvailable no encontrado en %s", meminfoPath)
}

func CheckRAM(meminfoPath string, needBytes uint64) error {
	free, err := MemAvailableBytes(meminfoPath)
	if err != nil {
		return fmt.Errorf("no pude leer RAM disponible: %w", err)
	}
	if free < needBytes {
		return fmt.Errorf("necesito %d MiB de RAM disponible, hay %d MiB (MemAvailable)", toMiB(needBytes), toMiB(free))
	}
	return nil
}
