#include "textflag.h"

TEXT ·cpuHypervisorPresent(SB), NOSPLIT, $0-1
	MOVL $1, AX
	CPUID
	SHRL $31, CX
	MOVB CL, ret+0(FP)
	RET

TEXT ·cpuHypervisorInterface(SB), NOSPLIT, $0-4
	MOVL $0x40000000, AX
	CPUID
	CMPL AX, $0x40000001
	JB unknown
	MOVL $0x40000001, AX
	CPUID
	MOVL AX, ret+0(FP)
	RET
unknown:
	MOVL $0, ret+0(FP)
	RET
