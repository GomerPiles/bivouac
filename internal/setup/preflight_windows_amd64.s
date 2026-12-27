#include "textflag.h"

TEXT ·cpuHypervisorPresent(SB), NOSPLIT, $0-1
	MOVL $1, AX
	CPUID
	SHRL $31, CX
	MOVB CL, ret+0(FP)
	RET
