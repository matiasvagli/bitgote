package isolate

import "io/fs"

// Account is a user of the machine.
type Account struct {
	Name   string
	UID    int
	Home   string
	Groups []int // every group the user belongs to, the primary one included
}

// FileInfo is what the checks need to know about a path.
type FileInfo struct {
	Mode fs.FileMode
	UID  int
}

// System is the part of the machine the checks look at. Tests answer it from
// maps, so they need neither root nor a real bitgote-agent.
type System interface {
	Current() (Account, error)
	// Lookup returns ErrUserMissing when there is no such user.
	Lookup(name string) (Account, error)
	// Stat follows links, Lstat does not.
	Stat(path string) (FileInfo, error)
	Lstat(path string) (FileInfo, error)
}
