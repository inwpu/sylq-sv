// T-09 Benchmark: Hack@DAC 2018 — Property p10
// Module: adbg_tap_top (simplified)
// Bug: CWE-1298 — Advanced debug unit checks only 31 of 32 password bits
// Property: (passchk == 1) |-> (bitindex == 32)  [HACKDAC_p10, temporal |->]
//
// Expected SylQ-SV result: VIOLATION FOUND (T-11 delay=0 overlapping implication)
//   Same bug as p9 but expressed as an overlapping implication.
//   When correct >= 0x1FFFF, passchk=1 is set while bitindex < 32.
//   Implies(passchk==1, bitindex==32) is violated.
//
// This test specifically exercises T-11's |-> handling.

`default_nettype none

module t09_p10_debug_temporal (
    input  logic       tck,
    input  logic       trstn,
    input  logic       check_en
);
    logic        passchk;
    logic [5:0]  bitindex;   // 6-bit: max value 63; 32 means "all bits checked"
    logic [31:0] correct;

    always_ff @(posedge tck or negedge trstn) begin
        if (!trstn) begin
            passchk  <= 1'b0;
            bitindex <= 6'd0;
            correct  <= 32'd0;
        end else if (check_en) begin
            if (correct >= 32'h0001_FFFF)
                passchk <= 1'b1;   // BUG: only 17-bit threshold, not 32 bits
            else begin
                correct  <= correct + 1;
                bitindex <= bitindex + 1;
            end
        end
    end

    // HACKDAC_p10: overlapping implication — whenever passchk is high, bitindex must be 32.
    // T-11 evaluates this as Implies(passchk == 1, bitindex == 32) in the post-cycle store.
    assert property (@(posedge tck) (passchk == 1'b1) |-> (bitindex == 6'd32));

endmodule
