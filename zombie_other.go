//go:build !linux && !darwin && !windows

package main

func isZombie(pid int) bool { return false }
