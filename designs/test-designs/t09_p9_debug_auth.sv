// T-09 Benchmark: Hack@DAC 2018 — Property p9
// Module: adbg_tap_top (simplified)
// Bug: CWE-1221 — Incorrect password check in debug unit (only 31 of 32 bits checked)
// Property: ~((passchk==1) && ~(bitindex==32))
//   i.e., if passchk is set, bitindex must equal 32 (all bits verified).
//
// Expected SylQ-SV result: VIOLATION FOUND
//   Bug: correct >= 32'h0001_FFFF sets passchk=1 before bitindex reaches 32.
//   (17 bits are enough to pass — bitindex can be 17 when passchk becomes 1)
//
// From hackatdac18-2018-soc/ips/adv_dbg_if/rtl/adbg_tap_top.v lines 253-257

`default_nettype none

module t09_p9_debug_auth (
    input  logic       tck,
    input  logic       trstn,    // active-low reset
    input  logic       check_en  // when high, check the password bit
);
    logic        passchk;
    logic [5:0]  bitindex;   // 6-bit: holds 0..63; 32 means all bits verified
    logic [31:0] correct;

    always_ff @(posedge tck or negedge trstn) begin
        if (!trstn) begin
            passchk  <= 1'b0;
            bitindex <= 5'd0;
            correct  <= 32'd0;
        end else if (check_en) begin
            // BUG from adbg_tap_top.v:
            // passchk fires when correct >= 32'h0001_FFFF (only 17-bit threshold!),
            // not when bitindex reaches 32.
            if (correct >= 32'h0001_FFFF)
                passchk <= 1'b1;
            else begin
                correct  <= correct + 1;
                bitindex <= bitindex + 1;
            end
        end
    end

    // HACKDAC_p9: if password check passed, all 32 bits must have been verified.
    // Reachable violation: correct >= 0x1FFFF (17 bits) triggers passchk=1
    // while bitindex can be well below 32.
    assert property (@(posedge tck) check_en |->
        ~((passchk == 1'b1) && (bitindex != 6'd32)));

endmodule
