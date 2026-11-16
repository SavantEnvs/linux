/*
 * Known-answer probe, ported from tools/testing/selftests/bpf/prog_tests/btf_dump.c
 * (test_btf_dump_case): parse the BTF of a clang-built btf_dump_test_case_*.bpf.o and dump every
 * type as C. test.sh diffs the output against the START/END-EXPECTED-OUTPUT block of the upstream
 * test case source, exactly as the selftest does.
 * usage: kat_btf_dump <obj.bpf.o> known|unknown   (unknown = selftest's !known_ptr_sz: force 8)
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "btf.h"

static void out(void *ctx, const char *fmt, va_list ap)
{
	vfprintf(ctx, fmt, ap);
}

int main(int argc, char **argv)
{
	struct btf *btf;
	struct btf_dump *d;
	__u32 id, n;
	int err = 0;

	if (argc != 3)
		return 2;
	btf = btf__parse_elf(argv[1], NULL);
	if (!btf)
		return 1;
	if (strcmp(argv[2], "known"))
		btf__set_pointer_size(btf, 8);
	else if (btf__pointer_size(btf) != 8)
		return 1;
	d = btf_dump__new(btf, out, stdout, NULL);
	if (!d)
		return 1;
	n = btf__type_cnt(btf);
	for (id = 1; id < n && !err; id++)
		err = btf_dump__dump_type(d, id);
	btf_dump__free(d);
	btf__free(btf);
	return err ? 1 : 0;
}
