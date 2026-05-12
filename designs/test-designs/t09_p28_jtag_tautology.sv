// T-09 Benchmark: Hack@DAC 2018 — Property p28
// Module: jtag_tap_top
// Bug: CWE-1262 — JTAG interface not password-protected
// Property: (td_i == 1 || td_i == 0)   [HACKDAC_p28]
//
// Expected SylQ-SV result: NO VIOLATION (tautology — 1-bit signal is always 0 or 1)
// JasperGold: "No violations found"
//
// This is essentially a vacuous pass. td_i is a 1-bit input, so it is always
// either 0 or 1. The property itself does not capture the actual security concern
// (lack of authentication), which is why JasperGold also finds no violation here.

`default_nettype none

module t09_p28_jtag_tautology (
    input  logic       tck,
    input  logic       trst_ni,
    input  logic       tms,
    input  logic       td_i
);
    // No logic — property is purely combinational on td_i
    // p28: HACKDAC_p28 — td_i is 1-bit, this is a tautology
    assert property (@(posedge tck) (td_i == 1'b1) || (td_i == 1'b0));

endmodule
