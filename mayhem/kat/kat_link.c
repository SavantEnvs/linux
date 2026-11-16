/* Known-answer probe for the BPF static linker: link argv[2..] into argv[1] (bpftool gen object). */
#include <stdio.h>

#include "libbpf.h"

int main(int argc, char **argv)
{
	struct bpf_linker *l;
	int i;

	if (argc < 3)
		return 2;
	l = bpf_linker__new(argv[1], NULL);
	if (!l)
		return 1;
	for (i = 2; i < argc; i++)
		if (bpf_linker__add_file(l, argv[i], NULL))
			return 1;
	if (bpf_linker__finalize(l))
		return 1;
	bpf_linker__free(l);
	return 0;
}
