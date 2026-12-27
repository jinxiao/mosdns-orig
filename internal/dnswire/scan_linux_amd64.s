//go:build !purego && !race

#include "textflag.h"

// Bridge Go ABI0 to the ZeroLang read-only leaf ABI. Keep the leaf intact,
// including its internal branches and both return instructions.
TEXT ·dotMask(SB), NOSPLIT, $0-24
	MOVQ name_base+0(FP), DI
	MOVQ name_len+8(FP), SI
	CALL qname<>(SB)
	MOVQ AX, ret+16(FP)
	RET

TEXT qname<>(SB), NOSPLIT|NOFRAME, $0-0
#include "qname.h"
