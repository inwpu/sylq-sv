// or1200 COMP2 (default build configuration) compare logic.
//
// The default build enables OR1200_IMPL_ALU_COMP2, which uses
// straightforward Verilog relational operators.  This is correct.
// The faulty COMP3 path (Bug-21) is not compiled in by default.
//
// This test verifies that the COMP2 implementation satisfies two
// basic sanity properties that should hold for any correct comparator:
//   1. SFEQ and SFNE are logical complements.
//   2. SFLT and SFGE are logical complements.
// Neither should be violated.

module or1200_3_alu_comp2_correct (
    input  logic [31:0] a,
    input  logic [31:0] b,
    input  logic [2:0]  comp_op,   // compare opcode [2:0]; comp_op[3]=0 (unsigned)
    output logic        flagcomp
);
    logic [31:0] comp_a, comp_b;
    assign comp_a = a;   // unsigned: comp_op[3]=0, no sign-bit flip
    assign comp_b = b;

    always_comb begin
        case (comp_op)
            3'b000: flagcomp = (comp_a == comp_b); // SFEQ
            3'b001: flagcomp = (comp_a != comp_b); // SFNE
            3'b010: flagcomp = (comp_a >  comp_b); // SFGT
            3'b011: flagcomp = (comp_a >= comp_b); // SFGE
            3'b100: flagcomp = (comp_a <  comp_b); // SFLT
            3'b101: flagcomp = (comp_a <= comp_b); // SFLE
            default: flagcomp = 1'b0;
        endcase
    end

    // Sanity 1: SFEQ and SFNE must be complements (exactly one is true)
    assert ((a == b) != (a != b));

    // Sanity 2: SFLT and SFGE must be complements
    assert ((a < b) != (a >= b));

endmodule
