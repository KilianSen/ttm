package main

import "golang.org/x/sys/unix"

const sZomb = 5 // SZOMB in <sys/proc.h>

func isZombie(pid int) bool {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	return err == nil && kp.Proc.P_stat == sZomb
}
