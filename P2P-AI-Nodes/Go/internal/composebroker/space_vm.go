package composebroker

// space_vm.go -- commands that run under a Linux kernel of the owner's choice (docs/features/peer-spaces.md, kind vm).
//
// A container shares the provider's kernel, so a kernel patch, a module or a driver cannot be tried in one. A space of
// the kind vm has QEMU and a compiler inside: `exec` with a `vm` object starts a virtual machine in the container, with
// the owner's kernel or the image's own, shares /workspace with it, runs the command and returns the console. The
// program that does this is `vmrun` of the provider's image (deploy/vm/vmrun).
//
// SECURITY controls:
//   - Two walls: the guest kernel runs in QEMU, and QEMU runs as an ordinary user without capabilities, network or
//     devices in the space's container. A broken guest kernel cannot reach the provider's kernel directly.
//   - The kernel command line is built from an allow-list, so it cannot replace the init program or the console that
//     the result is read from (CWE-88).
//   - Memory and time are bounded by the space's own limits (CWE-770).
//
// Dependencies: Go standard library only.

import (
	"regexp"
	"strconv"
	"strings"
)

// vmParamRe are the kernel parameters an owner may set.
var vmParamRe = []*regexp.Regexp{
	regexp.MustCompile(`^(nokaslr|debug|ignore_loglevel|slub_debug|nosmp|nosmap|nosmep|nopti|page_poison=(on|off|0|1))$`),
	regexp.MustCompile(`^(loglevel=[0-8]|oops=panic|panic_on_warn=[01]|softlockup_panic=[01]|hung_task_panic=[01])$`),
	regexp.MustCompile(`^(init_on_alloc|init_on_free|page_owner|kmemleak|randomize_kstack_offset|kfence\.sample_interval)=(on|off|[0-9]{1,5})$`),
	regexp.MustCompile(`^(slub_debug|kasan|kasan\.fault|kasan\.mode|kcsan\.early_enable|mitigations|lsm|apparmor|selinux|lockdown|vsyscall|preempt)=[a-z0-9_,]{1,64}$`),
	regexp.MustCompile(`^(dyndbg|ftrace|trace_event|ftrace_filter)=[A-Za-z0-9_:,*.-]{1,128}$`),
	regexp.MustCompile(`^(hugepages|nr_cpus|maxcpus|log_buf_len)=[0-9]{1,4}[KMG]?$`),
}

// vmCommand builds the vmrun command for a `vm` object {kernel, params, memory_mb} and the owner's argv.
// The kernel is a path in /workspace, or empty for the image's own kernel.
func vmCommand(v any, argv []string, secs int, spaceMem int64) ([]string, *Error) {
	o, ok := v.(map[string]any)
	if !ok {
		return nil, badSpace("vm must be an object {kernel, params, memory_mb}")
	}
	for k := range o {
		if k != "kernel" && k != "params" && k != "memory_mb" {
			return nil, badSpace("vm takes kernel, params and memory_mb")
		}
	}
	// QEMU itself and the shared folder need room besides the guest's memory.
	top := spaceMem>>20 - 192
	if top < 128 {
		return nil, badSpace("a vm run needs a space with at least 320 MB of memory")
	}
	mem, e := wholeIn(o, "memory_mb", min(512, top), 128, top)
	if e != nil {
		return nil, e
	}
	kernel := "builtin"
	if o["kernel"] != nil {
		if kernel, e = spacePath(o["kernel"], ""); e != nil {
			return nil, e
		}
	}
	params, _ := o["params"].([]any)
	if o["params"] != nil && params == nil || len(params) > 24 {
		return nil, badSpace("vm.params must be a list of at most 24 kernel parameters")
	}
	line := make([]string, 0, len(params))
	for _, p := range params {
		s, _ := p.(string)
		fine := false
		for _, re := range vmParamRe {
			fine = fine || re.MatchString(s)
		}
		if !fine {
			return nil, refuse("vm_param", "a kernel parameter is not on the list of parameters a run may set")
		}
		line = append(line, s)
	}
	return append([]string{"/usr/local/bin/vmrun", "--kernel", kernel, "--memory", strconv.FormatInt(mem, 10),
		"--timeout", strconv.Itoa(secs), "--params", strings.Join(line, " "), "--"}, argv...), nil
}

// vmMarkRe is the last line vmrun prints: how the guest ended.
var vmMarkRe = regexp.MustCompile(`(?m)^NEXUS-VM-RESULT (exit|panic|timeout|no_boot)( [0-9]{1,3})?$`)

// vmResult adds what vmrun reported to an exec's answer: vm.result and the exit code of the command in the guest.
// SECURITY: a hint for the owner, not a fact: a program in the owner's own space could print the same line.
func vmResult(res map[string]any, text string) {
	all := vmMarkRe.FindAllStringSubmatch(text, -1)
	vm := map[string]any{"result": "unknown", "console": ".space/console.log"}
	if len(all) > 0 {
		last := all[len(all)-1]
		vm["result"] = last[1]
		if n, err := strconv.Atoi(strings.TrimSpace(last[2])); err == nil && last[1] == "exit" {
			vm["exit_code"] = n
		}
	}
	res["vm"] = vm
}
