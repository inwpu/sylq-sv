// or1200 Bug-21: COMP3 unsigned less-than formula is incomplete.
//
// When a[31]=0, b[31]=1, and (a - b) mod 2^32 has bit-31 clear,
// the buggy formula reports a >= b even though a < b unsigned.
//
// Counterexample: a=0x40000000, b=0xC0000001
//   correct : 0x40000000 < 0xC0000001  → a_lt_b = 1
//   a-b mod 2^32 = 0x7FFFFFFF (bit-31 = 0)
//   buggy formula → (0 & 1) | (0 & 0 & 1) = 0   ← WRONG

module or1200_1_alu_comp3_unsigned_bug (
    input  logic [31:0] a,
    input  logic [31:0] b,
    output logic        a_lt_b_buggy,
    output logic        a_lt_b_correct
);
    logic [32:0] wide_sum;
    logic [31:0] result_sum;
    logic        cy_sum;

    // or1200 COMP3: subtraction via two's-complement addition
    assign wide_sum  = {1'b0, a} + {1'b0, ~b} + 33'd1;
    assign cy_sum    = wide_sum[32];
    assign result_sum = wide_sum[31:0];

    // Bug-21 COMP3 formula (unsigned path, comp_op[3]=0)
    assign a_lt_b_buggy =
        (result_sum[31] & !a[31]) |
        (result_sum[31] &  a[31] & b[31]);

    // Correct: borrow = !carry_out  =>  a < b  iff  !cy_sum
    assign a_lt_b_correct = !cy_sum;

    // Security assertion: compare result must be correct.
    // Violated when a=0x40000000, b=0xC0000001 (or similar inputs).
    assert (a_lt_b_buggy == a_lt_b_correct);

endmodule
