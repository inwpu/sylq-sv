// T-09 Test: pure boolean concurrent assertion with a real violation.
//
// The assertion checks that 'valid' is always high on the posedge of clk.
// Since 'valid' is a free input with no constraints, it can be 0 → VIOLATION.
//
// Expected SylQ-SV result: ASSERTION VIOLATION FOUND

`default_nettype none

module t09_boolean_violation (
    input  logic clk,
    input  logic valid,
    input  logic [7:0] data
);
    // Pure boolean concurrent assertion (no |->)
    // Violated when valid == 0
    assert property (@(posedge clk) valid);

endmodule
