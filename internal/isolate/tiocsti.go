package isolate

import "strings"

// TIOCSTIPath is the kernel switch for the ioctl that pushes characters into
// the input of a terminal.
const TIOCSTIPath = "/proc/sys/dev/tty/legacy_tiocsti"

// TIOCSTIAllowed reports whether a process can still type into the terminal of
// another. content and err are the result of reading TIOCSTIPath. Only a 0
// proves it is off: kernels without the switch (before 6.2) always allow it.
func TIOCSTIAllowed(content []byte, err error) bool {
	return err != nil || strings.TrimSpace(string(content)) != "0"
}
