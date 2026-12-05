//go:build darwin || freebsd || linux || openbsd

package aghos

import (
	"fmt"
	"os/user"
	"strconv"
	"syscall"
)

// groupID returns the numeric ID of the group named groupName or, when
// groupName is a decimal number, that number itself.  Android has no
// /etc/group entry for the IDs the mod uses, so a numeric value must not be
// looked up by name.
func groupID(groupName string) (gid int, err error) {
	id, parseErr := strconv.Atoi(groupName)
	if parseErr == nil {
		if id < 0 {
			return 0, fmt.Errorf("negative gid %d", id)
		}

		return id, nil
	}

	g, err := user.LookupGroup(groupName)
	if err != nil {
		return 0, fmt.Errorf("looking up group: %w", err)
	}

	gid, err = strconv.Atoi(g.Gid)
	if err != nil {
		return 0, fmt.Errorf("parsing gid: %w", err)
	}

	return gid, nil
}

func setGroup(groupName string) (err error) {
	gid, err := groupID(groupName)
	if err != nil {
		return err
	}

	err = syscall.Setgid(gid)
	if err != nil {
		return fmt.Errorf("setting gid: %w", err)
	}

	return nil
}

func setUser(userName string) (err error) {
	u, err := user.Lookup(userName)
	if err != nil {
		return fmt.Errorf("looking up user: %w", err)
	}

	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return fmt.Errorf("parsing uid: %w", err)
	}

	err = syscall.Setuid(uid)
	if err != nil {
		return fmt.Errorf("setting uid: %w", err)
	}

	return nil
}
