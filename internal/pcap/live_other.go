//go:build !linux

package pcap

import "os/exec"

func nativeProbe() error { return errNativeUnsup }

func openNative(string, bool) (source, error) { return nil, errNativeUnsup }

func setDeathSig(*exec.Cmd) {}
